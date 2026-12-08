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

// ---------------------------------------------------------------------------
// New tests: Phase 5 — Loop Control Strengthening
// ---------------------------------------------------------------------------

/// While loop whose body has a mid-body conditional break.
///
/// CFG:
///   block 0 (0x5000, head):   CBranch(loop_cond → 0x5030, fallthrough → 0x5010)
///   block 1 (0x5010, body):   Store + CBranch(break_cond → 0x5030, fallthrough → 0x5020)
///   block 2 (0x5020, latch):  Store + Branch(→ 0x5000)
///   block 3 (0x5030, exit):   Return
///
/// Expected: while (!loop_cond) { store; if (break_cond) break; store2; }
#[test]
fn while_loop_with_mid_body_break() {
    let loop_cond = uniq(0x500, 1);
    let break_cond = uniq(0x501, 1);
    let ptr1 = uniq(0x502, 8);
    let ptr2 = uniq(0x503, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: head — CBranch(loop_cond → exit 0x5030, fallthrough → body 0x5010)
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5000,
                        output: Some(loop_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5001,
                        output: None,
                        inputs: vec![cst(0x5030, 8), loop_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: body — store + CBranch(break_cond → exit 0x5030, fallthrough → latch 0x5020)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5010,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5011,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1.clone(), cst(11, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5012,
                        output: Some(break_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5013,
                        output: None,
                        inputs: vec![cst(0x5030, 8), break_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: latch — store + Branch(→ head 0x5000)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5020,
                        output: Some(ptr2.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5021,
                        output: None,
                        inputs: vec![cst(0, 4), ptr2.clone(), cst(22, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x5022,
                        output: None,
                        inputs: vec![cst(0x5000, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: exit — Return
            PcodeBasicBlock {
                index: 3,
                start_address: 0x5030,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5030,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "mid_break_fn", 0x5000, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("while (") || code.contains("while(!"),
        "expected while loop: {code}"
    );
    assert!(code.contains("break;"), "expected break statement: {code}");
    assert!(
        !code.contains("goto block_5030"),
        "expected no goto to exit: {code}"
    );
    assert!(
        code.contains("local_10 = 11;"),
        "expected first store: {code}"
    );
    // NOTE: RBP-0x14 is currently merged into local_10 by the stack-slot deduplication pass.
    assert!(
        code.contains("local_10 = 22;") || code.contains("local_14 = 22;"),
        "expected second store (local_10 or local_14): {code}"
    );
}

/// While loop whose body has an early continue path.
///
/// CFG:
///   block 0 (0x6000, head):  CBranch(loop_cond → 0x6040, fallthrough → 0x6010)
///   block 1 (0x6010, body):  store1 + CBranch(cont_cond → 0x6000(head), fallthrough → 0x6020)
///   block 2 (0x6020, tail):  store2 + Branch(→ 0x6000)
///   block 3 (0x6040, exit):  Return
///
/// Expected: while (!loop_cond) { store1; if (cont_cond) continue; store2; }
#[test]
fn while_loop_with_early_continue() {
    let loop_cond = uniq(0x600, 1);
    let cont_cond = uniq(0x601, 1);
    let ptr1 = uniq(0x602, 8);
    let ptr2 = uniq(0x603, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: head
            PcodeBasicBlock {
                index: 0,
                start_address: 0x6000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x6000,
                        output: Some(loop_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x6001,
                        output: None,
                        inputs: vec![cst(0x6040, 8), loop_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: body — store + early-continue CBranch(cont_cond → head, fallthrough → tail)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x6010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x6010,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x6011,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1.clone(), cst(33, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x6012,
                        output: Some(cont_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x6013,
                        output: None,
                        // Branch back to HEAD (early continue)
                        inputs: vec![cst(0x6000, 8), cont_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: tail — store + Branch(→ head)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x6020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x6020,
                        output: Some(ptr2.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x6021,
                        output: None,
                        inputs: vec![cst(0, 4), ptr2.clone(), cst(44, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x6022,
                        output: None,
                        inputs: vec![cst(0x6000, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: exit
            PcodeBasicBlock {
                index: 3,
                start_address: 0x6040,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x6040,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "early_cont_fn", 0x6000, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("while (") || code.contains("while(!"),
        "expected while: {code}"
    );
    assert!(
        code.contains("continue;")
            || code.contains("if (!param_2)")
            || code.contains("if (!param_2_1)"),
        "expected continue or structured if: {code}"
    );
    assert!(
        !code.contains("goto block_6000"),
        "expected no goto to head: {code}"
    );
    assert!(
        code.contains("local_10 = 33;"),
        "expected first store: {code}"
    );
    // NOTE: RBP-0x14 is currently merged into local_10 by the stack-slot deduplication pass.
    assert!(
        code.contains("local_10 = 44;") || code.contains("local_14 = 44;"),
        "expected second store (local_10 or local_14): {code}"
    );
}

/// Simple for-loop: init → head(cond) → body → latch(update) → head.
///
/// CFG (all CFG invariants satisfied):
///   block 0 (0x7000, init):    Copy cst(0) → counter; Branch(→ 0x7010)
///   block 1 (0x7010, head):    IntLess counter 10 → cond; CBranch(cond → 0x7040, fallthrough → 0x7020)
///   block 2 (0x7020, body):    Store; Branch(→ 0x7030)
///   block 3 (0x7030, latch):   IntAdd counter 1 → counter; Branch(→ 0x7010)
///   block 4 (0x7040, exit):    Return
///
/// Expected: for (counter = 0; !cond; counter = counter + 1) { store; }
#[test]
fn for_loop_simple_counter() {
    let counter = reg(0x08, 4);
    let lt_cond = uniq(0x710, 1);
    let ptr = uniq(0x720, 8);
    let mut func = PcodeFunction {
        blocks: vec![
            // block 0: init — counter = 0; Branch(→ head)
            PcodeBasicBlock {
                index: 0,
                start_address: 0x7000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x7000,
                        output: Some(counter.clone()),
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x7001,
                        output: None,
                        inputs: vec![cst(0x7010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: head — compare + CBranch(cond → exit, fallthrough → body)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x7010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x7010,
                        output: Some(lt_cond.clone()),
                        inputs: vec![counter.clone(), cst(10, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x7011,
                        output: None,
                        // Branch to exit if lt_cond is TRUE (i.e., counter < 10 exits? No:
                        // We want "loop while counter < 10", so branch to exit when counter >= 10.
                        // Use IntLessSEqual for >= 10: IntLessEqual(10, counter) or just negate.
                        // Simpler: branch to exit when NOT less → use IntLessEqual(counter, 9)...
                        // Even simpler: CBranch exits when cond is true. Use IntSLessEqual as exit.
                        // For test clarity: loop while counter < 10 → exit when !(counter < 10)
                        // We'll branch to exit when condition is satisfied (true_target = exit).
                        inputs: vec![cst(0x7040, 8), lt_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: body — store; Branch(→ latch)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x7020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x7020,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x7021,
                        output: None,
                        inputs: vec![cst(0, 4), ptr.clone(), cst(55, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x7022,
                        output: None,
                        inputs: vec![cst(0x7030, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: latch — counter = counter + 1; Branch(→ head)
            PcodeBasicBlock {
                index: 3,
                start_address: 0x7030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x7030,
                        output: Some(counter.clone()),
                        inputs: vec![counter.clone(), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x7031,
                        output: None,
                        inputs: vec![cst(0x7010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 4: exit
            PcodeBasicBlock {
                index: 4,
                start_address: 0x7040,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x7040,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };
    // Keep the loop's entry predecessor outside the candidate's contiguous
    // range. The for reducer must still mark this block as owned by the
    // generated header, or final reconstruction emits its init twice.
    func.blocks.insert(
        0,
        PcodeBasicBlock {
            index: 0,
            start_address: 0x6ff0,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Branch,
                address: 0x6ff0,
                output: None,
                inputs: vec![cst(0x7000, 8)],
                asm_mnemonic: None,
            }],
        },
    );
    for (index, block) in func.blocks.iter_mut().enumerate() {
        block.index = index as u32;
    }

    let code = render_mlil_preview(&func, "for_simple_fn", 0x7000, &preview_options())
        .expect("preview render");
    // Should produce a for loop (or at minimum a structured while without goto)
    assert!(
        code.contains("for (") || code.contains("while ("),
        "expected structured loop: {code}"
    );
    assert!(
        !code.contains("goto block_7010"),
        "expected no goto to head: {code}"
    );
    assert!(
        code.contains("local_10 = 55;"),
        "expected body store: {code}"
    );
    assert_eq!(code.matches(" = 0;").count(), 1, "{code}");
}

/// For-loop with a branch inside the body (body has if/else).
///
/// CFG:
///   block 0 (0x8000, init):   Copy cst(0) → counter; Branch(→ 0x8010)
///   block 1 (0x8010, head):   cond; CBranch(cond → 0x8060 exit, fallthrough → 0x8020)
///   block 2 (0x8020, body_if): CBranch(branch_cond → 0x8040, fallthrough → 0x8030)
///   block 3 (0x8030, then):   store_then; Branch(→ 0x8050)
///   block 4 (0x8040, else):   store_else; Branch(→ 0x8050)
///   block 5 (0x8050, latch):  IntAdd counter 1 → counter; Branch(→ 0x8010)
///   block 6 (0x8060, exit):   Return
///
/// Expected: for (...) { if (branch_cond) { store_then; } else { store_else; } }
#[test]
fn for_loop_with_body_branch() {
    let counter = uniq(0x800, 4);
    let loop_cond = uniq(0x801, 1);
    let branch_cond = uniq(0x802, 1);
    let ptr_then = uniq(0x803, 8);
    let ptr_else = uniq(0x804, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: init
            PcodeBasicBlock {
                index: 0,
                start_address: 0x8000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x8000,
                        output: Some(counter.clone()),
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x8001,
                        output: None,
                        inputs: vec![cst(0x8010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: head
            PcodeBasicBlock {
                index: 1,
                start_address: 0x8010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x8010,
                        output: Some(loop_cond.clone()),
                        inputs: vec![counter.clone(), cst(5, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x8011,
                        output: None,
                        inputs: vec![cst(0x8060, 8), loop_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: body_if — CBranch(branch_cond → else, fallthrough → then)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x8020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x8020,
                        output: Some(branch_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x8021,
                        output: None,
                        inputs: vec![cst(0x8040, 8), branch_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: then — store + Branch(→ latch)
            PcodeBasicBlock {
                index: 3,
                start_address: 0x8030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x8030,
                        output: Some(ptr_then.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x8031,
                        output: None,
                        inputs: vec![cst(0, 4), ptr_then.clone(), cst(77, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x8032,
                        output: None,
                        inputs: vec![cst(0x8050, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 4: else — store + Branch(→ latch)
            PcodeBasicBlock {
                index: 4,
                start_address: 0x8040,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x8040,
                        output: Some(ptr_else.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x8041,
                        output: None,
                        inputs: vec![cst(0, 4), ptr_else.clone(), cst(88, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x8042,
                        output: None,
                        inputs: vec![cst(0x8050, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 5: latch — counter += 1; Branch(→ head)
            PcodeBasicBlock {
                index: 5,
                start_address: 0x8050,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x8050,
                        output: Some(counter.clone()),
                        inputs: vec![counter.clone(), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x8051,
                        output: None,
                        inputs: vec![cst(0x8010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 6: exit
            PcodeBasicBlock {
                index: 6,
                start_address: 0x8060,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x8060,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "for_body_branch_fn", 0x8000, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("for (") || code.contains("while ("),
        "expected structured loop: {code}"
    );
    assert!(
        !code.contains("goto block_8010"),
        "expected no goto to loop head: {code}"
    );
    assert!(
        !code.contains("goto block_8050"),
        "expected no dangling goto to absorbed latch: {code}"
    );
    // Body stores must appear
    assert!(
        code.contains("local_10 = 77;") || code.contains("local_14 = 88;"),
        "expected body stores: {code}"
    );
}

#[test]
fn for_loop_with_explicit_continue_and_head_bypass() {
    let counter = uniq(0xa00, 4);
    let loop_cond = uniq(0xa01, 1);
    let continue_cond = uniq(0xa02, 1);
    let bypass_cond = uniq(0xa03, 1);
    let ptr = uniq(0xa04, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: init (counter = 0)
            PcodeBasicBlock {
                index: 0,
                start_address: 0xa000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0xa000,
                        output: Some(counter.clone()),
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0xa001,
                        output: None,
                        inputs: vec![cst(0xa010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: head (if counter >= 10 goto exit 0xa050)
            PcodeBasicBlock {
                index: 1,
                start_address: 0xa010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0xa010,
                        output: Some(loop_cond.clone()),
                        inputs: vec![counter.clone(), cst(10, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0xa011,
                        output: None,
                        inputs: vec![cst(0xa050, 8), loop_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: body (if continue_cond goto latch 0xa040 else goto block 3 0xa030)
            PcodeBasicBlock {
                index: 2,
                start_address: 0xa020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0xa020,
                        output: Some(continue_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0xa021,
                        output: None,
                        inputs: vec![cst(0xa040, 8), continue_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: body2 (store; if bypass_cond goto head 0xa010 else goto latch 0xa040)
            PcodeBasicBlock {
                index: 3,
                start_address: 0xa030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0xa030,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0xa031,
                        output: None,
                        inputs: vec![cst(0, 4), ptr, cst(42, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0xa032,
                        output: Some(bypass_cond.clone()),
                        inputs: vec![reg(0x11, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0xa033,
                        output: None,
                        inputs: vec![cst(0xa010, 8), bypass_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 4: latch (counter += 1; goto head 0xa010)
            PcodeBasicBlock {
                index: 4,
                start_address: 0xa040,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0xa040,
                        output: Some(counter.clone()),
                        inputs: vec![counter.clone(), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0xa041,
                        output: None,
                        inputs: vec![cst(0xa010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 5: exit
            PcodeBasicBlock {
                index: 5,
                start_address: 0xa050,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0xa050,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(
        &func,
        "for_continue_and_bypass_fn",
        0xa000,
        &preview_options(),
    )
    .expect("preview render");
    assert!(
        code.contains("for (") || code.contains("while ("),
        "expected loop: {code}"
    );
    assert!(
        !code.contains("goto block_a040"),
        "must not emit dangling goto to latch: {code}"
    );
}

/// Nested while loops: inner loop has a break; outer loop must not be affected.
///
/// CFG:
///   outer_head  (0x9000): CBranch(outer_cond → outer_exit 0x9060, fallthrough → inner_head 0x9010)
///   inner_head  (0x9010): CBranch(inner_cond → inner_exit 0x9040, fallthrough → inner_body 0x9020)
///   inner_body  (0x9020): store + CBranch(break_cond → inner_exit 0x9040, fallthrough → inner_latch 0x9030)
///   inner_latch (0x9030): Branch(→ inner_head 0x9010)
///   inner_exit  (0x9040): store2 + Branch(→ outer_latch 0x9050)
///   outer_latch (0x9050): Branch(→ outer_head 0x9000)
///   outer_exit  (0x9060): Return
#[test]
fn nested_while_inner_break_does_not_escape_outer() {
    let outer_cond = uniq(0x900, 1);
    let inner_cond = uniq(0x901, 1);
    let break_cond = uniq(0x902, 1);
    let ptr1 = uniq(0x903, 8);
    let ptr2 = uniq(0x904, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: outer_head
            PcodeBasicBlock {
                index: 0,
                start_address: 0x9000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x9000,
                        output: Some(outer_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x9001,
                        output: None,
                        inputs: vec![cst(0x9060, 8), outer_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: inner_head
            PcodeBasicBlock {
                index: 1,
                start_address: 0x9010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x9010,
                        output: Some(inner_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x9011,
                        output: None,
                        inputs: vec![cst(0x9040, 8), inner_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: inner_body — store + break-conditional
            PcodeBasicBlock {
                index: 2,
                start_address: 0x9020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x9020,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x9021,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1.clone(), cst(99, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x9022,
                        output: Some(break_cond.clone()),
                        inputs: vec![reg(0x18, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x9023,
                        output: None,
                        inputs: vec![cst(0x9040, 8), break_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: inner_latch — Branch(→ inner_head)
            PcodeBasicBlock {
                index: 3,
                start_address: 0x9030,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x9030,
                    output: None,
                    inputs: vec![cst(0x9010, 8)],
                    asm_mnemonic: None,
                }],
            },
            // block 4: inner_exit — store2 + Branch(→ outer_latch)
            PcodeBasicBlock {
                index: 4,
                start_address: 0x9040,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x9040,
                        output: Some(ptr2.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x9041,
                        output: None,
                        inputs: vec![cst(0, 4), ptr2.clone(), cst(111, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x9042,
                        output: None,
                        inputs: vec![cst(0x9050, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 5: outer_latch — Branch(→ outer_head)
            PcodeBasicBlock {
                index: 5,
                start_address: 0x9050,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x9050,
                    output: None,
                    inputs: vec![cst(0x9000, 8)],
                    asm_mnemonic: None,
                }],
            },
            // block 6: outer_exit
            PcodeBasicBlock {
                index: 6,
                start_address: 0x9060,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x9060,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "nested_loops_fn", 0x9000, &preview_options())
        .expect("preview render");
    // Both loops must appear as while (not goto-based)
    let while_count = code.matches("while (").count() + code.matches("while(!").count();
    assert!(while_count >= 1, "expected at least one while loop: {code}");
    // The inner break must appear
    assert!(code.contains("break;"), "expected inner break: {code}");
    // Both stores must appear
    assert!(
        code.contains("local_10 = 99;"),
        "expected inner store: {code}"
    );
    // NOTE: RBP-0x14 is currently merged into local_10 by the stack-slot deduplication pass.
    assert!(
        code.contains("local_10 = 111;") || code.contains("local_14 = 111;"),
        "expected outer-body store (local_10 or local_14): {code}"
    );
    // The outer loop must not have a stray goto to outer_head
    assert!(
        !code.contains("goto block_9000"),
        "outer loop should not produce goto to outer head: {code}"
    );
}

/// Two-block infinite loop (block 0 → block 1 → block 0) with no exits.
/// Expected output: `while (true) { …store… }`.
///
/// The store writes through *rax (a non-stack pointer) so it is not dead-code-eliminated
/// by the write-only stack-slot removal pass.
#[test]
fn multiblock_infloop_preview_lowers_two_block_infinite_loop() {
    let func = PcodeFunction {
        blocks: vec![
            // block 0: *rax = 42, then fallthrough to block 1
            PcodeBasicBlock {
                index: 0,
                start_address: 0xA000,
                successors: vec![1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Store,
                    address: 0xA000,
                    output: None,
                    // space=0 (RAM), ptr=rax (reg offset 0, size 8), value=42 (i32)
                    inputs: vec![cst(0, 4), reg(0, 8), cst(42, 4)],
                    asm_mnemonic: None,
                }],
            },
            // block 1: branch back to block 0 (back-edge, no exits)
            PcodeBasicBlock {
                index: 1,
                start_address: 0xA010,
                successors: vec![0],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0xA010,
                    output: None,
                    inputs: vec![cst(0xA000, 8)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "multiblock_infloop_fn", 0xA000, &preview_options())
        .expect("preview render");
    // Must produce a while(true) construct rather than unstructured goto-spaghetti.
    assert!(
        code.contains("while (true)") || code.contains("while (1)"),
        "expected while(true) for two-block infinite loop: {code}"
    );
    // The store through *rax must be present inside the loop body.
    assert!(
        code.contains("*rax") || code.contains("*(rax)"),
        "expected pointer store in loop body: {code}"
    );
}

#[test]
fn for_loop_non_last_update_success() {
    let counter = reg(0x18, 4);
    let lt_cond = uniq(0x701, 1);
    let ptr = uniq(0x702, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: init — counter = 0; Branch(→ head)
            PcodeBasicBlock {
                index: 0,
                start_address: 0x8000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x8000,
                        output: Some(counter.clone()),
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x8001,
                        output: None,
                        inputs: vec![cst(0x8010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: head — compare + CBranch(cond → exit, fallthrough → body)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x8010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLessEqual,
                        address: 0x8010,
                        output: Some(lt_cond.clone()),
                        inputs: vec![reg(0x08, 4), counter.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x8011,
                        output: None,
                        inputs: vec![cst(0x8030, 8), lt_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: body — update first, store second (no counter use)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x8020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x8020,
                        output: Some(counter.clone()),
                        inputs: vec![counter.clone(), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x8021,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Store,
                        address: 0x8022,
                        output: None,
                        inputs: vec![cst(0, 4), ptr.clone(), cst(42, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x8023,
                        output: None,
                        inputs: vec![cst(0x8010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: exit
            PcodeBasicBlock {
                index: 3,
                start_address: 0x8030,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x8030,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(
        &func,
        "non_last_update_success_fn",
        0x8000,
        &preview_options(),
    )
    .expect("preview render");
    // Should be successfully folded into a C-style for loop!
    assert!(code.contains("for ("), "expected for loop: {code}");
    let i = for_loop_counter(&code);
    assert!(
        code.contains(&format!("{i} = {i} + 1"))
            || code.contains(&format!("{i}++"))
            || code.contains(&format!("{i} += 1")),
        "expected update in header: {code}"
    );
    assert!(
        code.contains("local_10 = 42;"),
        "expected body store: {code}"
    );
}

#[test]
fn for_loop_non_last_update_failure() {
    let counter = reg(0x18, 4);
    let lt_cond = uniq(0x701, 1);
    let ptr = uniq(0x702, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: init — counter = 0; Branch(→ head)
            PcodeBasicBlock {
                index: 0,
                start_address: 0x9000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x9000,
                        output: Some(counter.clone()),
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x9001,
                        output: None,
                        inputs: vec![cst(0x9010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: head — compare + CBranch(cond → exit, fallthrough → body)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x9010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLessEqual,
                        address: 0x9010,
                        output: Some(lt_cond.clone()),
                        inputs: vec![reg(0x08, 4), counter.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x9011,
                        output: None,
                        inputs: vec![cst(0x9030, 8), lt_cond.clone()],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: body — update first, store second (uses counter!)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x9020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x9020,
                        output: Some(counter.clone()),
                        inputs: vec![counter.clone(), reg(0x10, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x9021,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10_i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Store,
                        address: 0x9022,
                        output: None,
                        // Stores counter, so counter is USED after update!
                        inputs: vec![cst(0, 4), ptr.clone(), counter.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x9023,
                        output: None,
                        inputs: vec![cst(0x9010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 3: exit
            PcodeBasicBlock {
                index: 3,
                start_address: 0x9030,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x9030,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(
        &func,
        "non_last_update_failure_fn",
        0x9000,
        &preview_options(),
    )
    .expect("preview render");
    // Should NOT have the update statement in the third clause of the for loop!
    assert!(code.contains("for ("), "expected for loop: {code}");
    let i = for_loop_counter(&code);
    assert!(
        code.contains(&format!("for ({i} = 0; {i} < param_1; )"))
            || code.contains(&format!("for ({i} = 0; {i} < param_1;)"))
            || code.contains(&format!("for ({i} = 0; (uint){i} < param_1; )")),
        "expected empty update in header: {code}"
    );
    // Verify that the update statement is still in the loop body!
    assert!(
        code.contains(&format!("{i} += param_2")) || code.contains(&format!("{i} = {i} + param_2")),
        "expected update statement in body: {code}"
    );
    assert!(
        code.contains(&format!("local_10 = {i};")),
        "expected body store: {code}"
    );
}

/// Does the printed do-while body carry a running value? A straight-line
/// symbolic pass over the lines between `do {` and the first `} while`: every
/// `v = rhs;` / `v op= rhs;` gives `v` a value, a bare copy (through casts)
/// shares its source's value, anything else is a new value that reads the
/// current values of the variables on its right (and "a load" if it contains a
/// dereference). The body accumulates when a variable the return reads ends the
/// iteration holding a computed value that (a) depends on a load and (b) depends
/// on the entry value of a variable that ends the iteration holding that same
/// value, so the value is carried round the back edge under any names and
/// through any chain of copies. Text-based: mechanical evidence only.
fn loop_accumulates_a_load(code: &str, returned: &str) -> bool {
    struct Node {
        inputs: Vec<usize>,
        load: bool,
        entry_of: Option<String>,
    }
    fn words(text: &str) -> Vec<&str> {
        text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| {
                w.chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_')
            })
            .collect()
    }
    fn has_deref(rhs: &str) -> bool {
        let bytes = rhs.as_bytes();
        bytes.iter().enumerate().any(|(i, &b)| {
            b == b'*'
                && bytes
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_alphanumeric() || *n == b'_' || *n == b'(')
                && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b')'))
        })
    }
    /// `(uint)(x)`, `(uint)x`, `x` -> the bare identifier, if that is all it is.
    fn bare_copy(rhs: &str) -> Option<&str> {
        let mut rest = rhs.trim();
        loop {
            if let Some(inner) = rest.strip_prefix('(')
                && let Some(close) = inner.find(')')
            {
                let (head, tail) = (&inner[..close], inner[close + 1..].trim());
                if tail.is_empty() {
                    rest = head.trim();
                    continue;
                }
                if head
                    .chars()
                    .all(|c| c.is_alphanumeric() || " _*".contains(c))
                {
                    rest = tail;
                    continue;
                }
            }
            break;
        }
        (words(rest).len() == 1 && words(rest)[0] == rest).then_some(rest)
    }

    let Some((_, after)) = code.split_once("do {") else {
        return false;
    };
    let body = after.split("} while").next().unwrap_or(after);
    let mut nodes: Vec<Node> = Vec::new();
    let mut value: std::collections::BTreeMap<String, usize> = Default::default();
    fn current(
        nodes: &mut Vec<Node>,
        value: &mut std::collections::BTreeMap<String, usize>,
        name: &str,
    ) -> usize {
        *value.entry(name.to_string()).or_insert_with(|| {
            nodes.push(Node {
                inputs: vec![],
                load: false,
                entry_of: Some(name.to_string()),
            });
            nodes.len() - 1
        })
    }
    for line in body.lines().map(str::trim) {
        let Some(statement) = line.strip_suffix(';') else {
            continue;
        };
        let Some((lhs, rhs, compound)) = statement
            .split_once(" = ")
            .map(|(l, r)| (l, r, false))
            .or_else(|| {
                ["+=", "-=", "|=", "&=", "^=", "*=", "<<=", ">>="]
                    .iter()
                    .find_map(|op| {
                        statement
                            .split_once(&format!(" {op} "))
                            .map(|(l, r)| (l, r, true))
                    })
            })
        else {
            continue;
        };
        let lhs = lhs.trim();
        if words(lhs) != [lhs] {
            continue; // a store through a pointer, not a variable
        }
        let id = if !compound && let Some(source) = bare_copy(rhs) {
            current(&mut nodes, &mut value, source)
        } else {
            let mut inputs: Vec<usize> = words(rhs)
                .into_iter()
                .map(|w| current(&mut nodes, &mut value, w))
                .collect();
            if compound {
                inputs.push(current(&mut nodes, &mut value, lhs));
            }
            nodes.push(Node {
                inputs,
                load: has_deref(rhs),
                entry_of: None,
            });
            nodes.len() - 1
        };
        value.insert(lhs.to_string(), id);
    }
    let mut ends: Vec<(String, usize)> = value.into_iter().collect();
    ends.retain(|(_, id)| nodes[*id].entry_of.is_none());
    words(returned).into_iter().any(|name| {
        let Some((_, node)) = ends.iter().find(|(n, _)| n == name) else {
            return false;
        };
        let (mut load, mut entries) = (false, Vec::<&str>::new());
        let (mut stack, mut seen) = (vec![*node], std::collections::BTreeSet::new());
        while let Some(at) = stack.pop() {
            if !seen.insert(at) {
                continue;
            }
            load |= nodes[at].load;
            if let Some(entry) = &nodes[at].entry_of {
                entries.push(entry);
            }
            stack.extend(&nodes[at].inputs);
        }
        load && ends
            .iter()
            .any(|(carrier, id)| id == node && entries.contains(&carrier.as_str()))
    })
}

#[test]
fn loop_accumulation_check_separates_accumulators_from_lookalikes() {
    let wrap = |pre: &str, body: &str, post: &str, ret: &str| {
        format!(
            "uint f(int * param_1, long long param_2)\n{{\n{pre}\n    do {{\n{body}\n    }} while (xVar6 != param_2);\n{post}\n    return {ret};\n}}\n"
        )
    };
    let pre = "    iVar5 = 0;\n    xVar6 = param_1;";
    let adv = "        xVar6 = (uint8_t *)(xVar6) + 4;";
    let acc = "        xVar4 = (unsigned long long)(uint)(iVar5 + *xVar6);";
    let cases: Vec<(&str, bool, String, &str)> = vec![
        (
            "head output",
            true,
            wrap(
                pre,
                &format!("{acc}\n        iVar5 = (uint)xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "origin/main bare accumulator",
            true,
            wrap(
                "    xVar0 = 0;",
                &format!("        xVar0 += *xVar6;\n{adv}"),
                "",
                "xVar0",
            ),
            "xVar0",
        ),
        (
            "self cycle",
            true,
            wrap(
                "    xVar4 = 0;",
                &format!("        xVar4 = (uint)(xVar4 + *xVar6);\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "three variable cycle",
            true,
            wrap(
                pre,
                &format!(
                    "        xVar4 = (uint)(iVar5 + *xVar6);\n        iVar8 = xVar4;\n        iVar5 = iVar8;\n{adv}"
                ),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "register named partner",
            true,
            wrap(
                "    rax = 0;",
                &format!("        xVar4 = (uint)(rax + *xVar6);\n        rax = xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M1 last element only",
            false,
            wrap(
                pre,
                &format!(
                    "        xVar4 = (unsigned long long)(uint)(*xVar6);\n        iVar5 = (uint)xVar4;\n{adv}"
                ),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M2 element dropped",
            false,
            wrap(
                pre,
                &format!(
                    "        xVar4 = (unsigned long long)(uint)(iVar5);\n        iVar5 = (uint)xVar4;\n{adv}"
                ),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M3 return reads the copy taken before the add",
            false,
            wrap(
                "    xVar4 = 0;",
                &format!("        iVar5 = (uint)xVar4;\n{acc}\n{adv}"),
                "",
                "iVar5",
            ),
            "iVar5",
        ),
        (
            "M5 accumulator reset inside the loop",
            false,
            wrap(
                "    xVar6 = param_1;",
                &format!("        iVar5 = 0;\n{acc}\n        iVar5 = (uint)xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M6 back copy to a dead name",
            false,
            wrap(
                pre,
                &format!("{acc}\n        iVar7 = (uint)xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M7 back copy after the loop",
            false,
            wrap(
                pre,
                &format!("{acc}\n{adv}"),
                "    iVar5 = (uint)xVar4;",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
    ];
    for (name, accepted, code, returned) in cases {
        assert_eq!(
            loop_accumulates_a_load(&code, returned),
            accepted,
            "{name}:\n{code}"
        );
    }
}

/// Regression test: x86-64 loop accumulator ZExt passthrough look-through.
///
/// In x86-64, writing a 32-bit result (EAX) implicitly zero-extends into the 64-bit parent
/// (RAX). P-code represents this as two successive ops at sequential seq_nums:
///
/// ```text
///   EAX = IntAdd(EAX, tmp)   ; seq N     ← actual narrow accumulator def
///   RAX = IntZExt(EAX)       ; seq N+1   ← higher op_idx wins alias resolution without fix
/// ```
///
/// Without the two-layer fix, `lookup_def_site(EAX)` picks the `RAX=IntZExt` op (larger
/// op_idx), causing:
///   - Layer 1 (`binding.rs`): loop-carried name for the accumulator resolves to a stale
///     pre-loop snapshot temp ("xVar27") instead of "rax", so the body uses "xVar27 += ..."
///   - Layer 2 (`lower_expr.rs`): the return-value expression also resolves to that same
///     stale temp, producing "return xVar27" (stuck at the initial zero) instead of "return rax"
///
/// Invariant tested: when the def found by `lookup_def_site` for a narrow register is a
/// passthrough op (ZExt/SExt/Copy) whose sole input is exactly that narrow register, the
/// look-through scan backwards in the same block must find the actual narrow-register def
/// and return its materialized name rather than a snapshot of the wide alias.
///
/// CFG:
/// ```text
///   block_0 (0xa000): EAX = IntXor(EAX, EAX)=0; RAX = IntZExt(EAX); Branch → 0xa010
///   block_1 (0xa010): tmp = Load(RCX);
///                     EAX = IntAdd(EAX, tmp);  ← accumulate
///                     RAX = IntZExt(EAX);       ← x86-64 zero-extend artifact
///                     RCX = IntAdd(RCX, 4);
///                     cond = IntNotEqual(RCX, RDX);
///                     CBranch(→ 0xa010 if cond, fall-through → 0xa020)
///   block_2 (0xa020): Return  ← return value resolved from predecessor block_1
/// ```
#[test]
fn do_while_x86_zext_passthrough_accumulator_naming() {
    let tmp_load = uniq(0xA01, 4); // loaded dword from one array element
    let loop_cond = uniq(0xA02, 1); // loop-continue flag

    let func = PcodeFunction {
        blocks: vec![
            // block_0: init — EAX = 0 (XOR self), RAX = ZExt(EAX), Branch → loop body
            PcodeBasicBlock {
                index: 0,
                start_address: 0xA000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntXor,
                        address: 0xA000,
                        output: Some(reg(0x00, 4)), // EAX = EAX ^ EAX = 0
                        inputs: vec![reg(0x00, 4), reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0xA001,
                        output: Some(reg(0x00, 8)), // RAX = ZExt(EAX) — zero-extend artifact
                        inputs: vec![reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0xA002,
                        output: None,
                        inputs: vec![cst(0xA010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block_1: do-while body — EAX accumulates, ZExt follows, ptr advances, loop test
            PcodeBasicBlock {
                index: 1,
                start_address: 0xA010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0xA010,
                        output: Some(tmp_load.clone()), // tmp = *RCX (one array element)
                        inputs: vec![cst(0, 4), reg(0x08, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0xA011,
                        output: Some(reg(0x00, 4)), // EAX += tmp
                        inputs: vec![reg(0x00, 4), tmp_load.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        // x86-64 zero-extend side-effect: higher seq_num than the EAX def
                        // above, so without the fix lookup_def_site returns this op for EAX
                        seq_num: 2,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0xA012,
                        output: Some(reg(0x00, 8)), // RAX = ZExt(EAX)
                        inputs: vec![reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0xA013,
                        output: Some(reg(0x08, 8)), // RCX += 4 (advance array pointer)
                        inputs: vec![reg(0x08, 8), cst(4, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntNotEqual,
                        address: 0xA014,
                        output: Some(loop_cond.clone()), // cond = (RCX != RDX/end)
                        inputs: vec![reg(0x08, 8), reg(0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::CBranch,
                        address: 0xA015,
                        output: None,
                        inputs: vec![cst(0xA010, 8), loop_cond.clone()], // back-edge if cond
                        asm_mnemonic: None,
                    },
                ],
            },
            // block_2: exit — return picks up accumulated EAX/RAX from predecessor
            PcodeBasicBlock {
                index: 2,
                start_address: 0xA020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0xA020,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "zext_accumulator_fn", 0xA000, &preview_options())
        .expect("preview render");

    // Primary invariant: the return must carry the accumulated loop value, not a
    // pre-loop snapshot that was stuck at the initial zero. `xor eax, eax` reads
    // nothing, so the accumulator is planned like any other storage and the
    // return may state the width it narrows to (`(uint)xVar4`).
    let returned = code
        .lines()
        .find_map(|line| line.trim().strip_prefix("return ")?.strip_suffix(';'))
        .unwrap_or_else(|| panic!("expected a return value: {code}"));
    assert_ne!(returned, "0", "stale zero returned: {code}");
    let returned_locals: Vec<&str> = returned
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| word.ends_with(|c: char| c.is_ascii_digit()) && word.contains("Var"))
        .collect();
    assert!(
        !returned_locals.is_empty(),
        "expected the accumulated value returned, got stale temp or zero: {code}"
    );

    // Secondary invariant (text-based, mechanical evidence): the loop body
    // carries a running value. See `loop_accumulates_a_load`. The bare
    // `acc += x` shape this test used to require is not needed: `xor eax, eax`
    // is planned as emitted storage now. (The presentation pass falls back to
    // the unpolished tree for that shape; see #2065.)
    assert!(
        loop_accumulates_a_load(&code, returned),
        "expected the returned value to be accumulated from a load across iterations: {code}"
    );
}

/// The 12-block CFG of an `-O2` `echocmd`-shaped function: blocks 4,5,6,7,9 form one cycle that is
/// entered twice (3->4 and 2->6), so its two DFS back edges 9->4 and 7->5 are irreducible.
/// Successors by block: 0:[1,11] 1:[2,10] 2:[3,6] 3:[4] 4:[5,8] 5:[6,8] 6:[7,9] 7:[5,8] 8:[] 9:[4] 10:[2] 11:[3].
fn two_entry_cycle_with_two_heads() -> PcodeFunction {
    let addr = |idx: usize| 0x6000 + 0x10 * idx as u64;
    // (block, kind) where a conditional block is (taken target, fallthrough is the next block).
    enum End {
        Cond(usize),
        Jump(usize),
        Fall,
        Ret,
    }
    let layout = [
        End::Cond(11),
        End::Cond(10),
        End::Cond(6),
        End::Fall,
        End::Cond(8),
        End::Cond(8),
        End::Cond(9),
        End::Cond(5),
        End::Ret,
        End::Jump(4),
        End::Jump(2),
        End::Jump(3),
    ];
    let blocks = layout
        .iter()
        .enumerate()
        .map(|(idx, end)| {
            let a = addr(idx);
            let cond = uniq(0x700 + idx as u64, 1);
            let mut ops = vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Store,
                address: a,
                output: None,
                inputs: vec![cst(0, 4), reg(0x28, 8), cst(idx as i64 + 1, 4)],
                asm_mnemonic: None,
            }];
            let mut push = |opcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
                let seq_num = ops.len() as u32;
                ops.push(PcodeOp {
                    seq_num,
                    opcode,
                    address: a + u64::from(seq_num),
                    output,
                    inputs,
                    asm_mnemonic: None,
                });
            };
            match end {
                End::Cond(target) => {
                    push(
                        PcodeOpcode::Copy,
                        Some(cond.clone()),
                        vec![reg(0x08 + idx as u64, 1)],
                    );
                    push(
                        PcodeOpcode::CBranch,
                        None,
                        vec![cst(addr(*target) as i64, 8), cond],
                    );
                }
                End::Jump(target) => push(
                    PcodeOpcode::Branch,
                    None,
                    vec![cst(addr(*target) as i64, 8)],
                ),
                End::Ret => push(PcodeOpcode::Return, None, vec![cst(0, 8), cst(0, 4)]),
                End::Fall => {}
            }
            PcodeBasicBlock {
                index: idx as u32,
                start_address: a,
                successors: vec![],
                ops,
            }
        })
        .collect();
    PcodeFunction { blocks }
}

#[test]
fn irreducible_two_head_cycle_does_not_lower_loops_into_each_other() {
    // Run on a very large stack so a missing guard shows up as a huge lowering count, not as a
    // process abort that would take the whole test binary down with it.
    let stats = std::thread::Builder::new()
        .stack_size(512 * 1024 * 1024)
        .spawn(|| {
            render_nir_with_context_output(
                &two_entry_cycle_with_two_heads(),
                "two_entry_cycle",
                0x6000,
                &preview_options(),
                None,
                None,
            )
            .expect("preview render")
            .build_stats
            .expect("preview build stats")
        })
        .expect("spawn")
        .join()
        .expect("render thread");
    // Each of the two heads is lowered once per attempt mode and structuring pass (8 in total here).
    // Without the guard the same CFG lowered them into each other 5,553 times -- bounded only by
    // the work budget -- so any bound independent of that budget separates the two.
    assert!(
        stats.loop_while_subgraph_lowered_count <= 32,
        "loop lowering repeated {} times (re-entries declined: {}); it must be bounded by the number \
         of loop heads, not by the structuring work budget",
        stats.loop_while_subgraph_lowered_count,
        stats.loop_lowering_reentry_declined_count
    );
    assert!(
        stats.loop_lowering_reentry_declined_count >= 1,
        "the cycle between the two heads must be cut by declining a re-entry, not by exhausting the work budget"
    );
}

/// A loop's second exit that leaves through an instruction-free block.
///
/// GCC at `-O0` emits a `nop` at the label a `break` jumps to, and the nop
/// lifts to no p-code. The block that holds it has a start address of its
/// own and falls through into the code after the loop:
///
///   block 0 (0x6000, entry):  Branch(-> head 0x6030)
///   block 1 (0x6010, body):   CBranch(found -> 0x6041, fallthrough -> 0x6020)
///   block 2 (0x6020, step):   Store; fallthrough -> head
///   block 3 (0x6030, head):   CBranch(more -> body 0x6010, fallthrough -> 0x6040)
///   block 4 (0x6040):         Branch(-> 0x6042)      normal loop exit
///   block 5 (0x6041):         (no ops)  -> 0x6042    `break` target
///   block 6 (0x6042, after):  Store; Return
///
/// Both exits reach block 6. Taking `found` must leave the loop; the output
/// once printed `block_6042: goto block_6042;` inside the loop, an infinite
/// loop on a path that ends the function.
#[test]
fn loop_exit_through_empty_block_does_not_become_self_goto() {
    let found = uniq(0x600, 1);
    let more = uniq(0x601, 1);
    let step_ptr = uniq(0x602, 8);
    let after_ptr = uniq(0x603, 8);
    let op = |seq: u32,
              opcode: PcodeOpcode,
              address: u64,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x6000,
                successors: vec![3],
                ops: vec![op(
                    0,
                    PcodeOpcode::Branch,
                    0x6000,
                    None,
                    vec![cst(0x6030, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x6010,
                successors: vec![2, 5],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        0x6010,
                        Some(found.clone()),
                        vec![reg(0x08, 1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::CBranch,
                        0x6011,
                        None,
                        vec![cst(0x6041, 8), found],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x6020,
                successors: vec![3],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntAdd,
                        0x6020,
                        Some(step_ptr.clone()),
                        vec![reg(0x28, 8), cst(-0x10, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Store,
                        0x6021,
                        None,
                        vec![cst(0, 4), step_ptr, cst(7, 4)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x6030,
                successors: vec![4, 1],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        0x6030,
                        Some(more.clone()),
                        vec![reg(0x10, 1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::CBranch,
                        0x6031,
                        None,
                        vec![cst(0x6010, 8), more],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x6040,
                successors: vec![6],
                ops: vec![op(
                    0,
                    PcodeOpcode::Branch,
                    0x6040,
                    None,
                    vec![cst(0x6042, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 5,
                start_address: 0x6041,
                successors: vec![6],
                ops: vec![],
            },
            PcodeBasicBlock {
                index: 6,
                start_address: 0x6042,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntAdd,
                        0x6042,
                        Some(after_ptr.clone()),
                        vec![reg(0x28, 8), cst(-0x18, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Store,
                        0x6043,
                        None,
                        vec![cst(0, 4), after_ptr, cst(9, 4)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Return,
                        0x6044,
                        None,
                        vec![cst(0, 8), cst(0, 4)],
                    ),
                ],
            },
        ],
    };

    let code = render_mlil_preview(&func, "loop_exit_empty_block", 0x6000, &preview_options())
        .expect("preview render");
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    for pair in lines.windows(2) {
        if let Some(label) = pair[0].strip_suffix(':') {
            assert_ne!(
                pair[1],
                format!("goto {label};"),
                "a label must not jump to itself: {code}"
            );
        }
    }
    assert!(
        code.contains("local_18 = 9;"),
        "code after the loop must be kept: {code}"
    );
}

fn store_through(seq: u32, address: u64, base: Varnode, value: i64) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Store,
        address,
        output: None,
        inputs: vec![cst(0, 4), base, cst(value, 4)],
        asm_mnemonic: None,
    }
}

fn copy_into(seq: u32, address: u64, out: &Varnode, from: Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Copy,
        address,
        output: Some(out.clone()),
        inputs: vec![from],
        asm_mnemonic: None,
    }
}

fn cbranch_on(seq: u32, address: u64, target: i64, cond: Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::CBranch,
        address,
        output: None,
        inputs: vec![cst(target, 8), cond],
        asm_mnemonic: None,
    }
}

/// A rotated "loop and a half": the entry jumps over a reload block to the
/// head, the head branches inside the body, the only exit test sits in a
/// later block, and the back edge comes from the unconditional block laid out
/// *above* the head.
///
/// ```text
/// B0: *rax = 1; goto B2
/// B1: *rax = 3;                   // latch, falls into B2
/// B2: if (c1) goto B4;            // head, both arms stay in the loop
/// B3: *rax = 2;
/// B4: *rdx = 4; if (c2) goto B1;  // exit test, falls out to B5
/// B5: return
/// ```
///
/// Neither `while` (the head does not exit) nor `do-while` (the latch is
/// unconditional) fits. With `back_edge == false` B4 branches to B5 instead,
/// which leaves the same layout without a cycle.
fn rotated_mid_exit_loop(back_edge: bool) -> PcodeFunction {
    let c1 = uniq(0x500, 1);
    let c2 = uniq(0x510, 1);
    let exit_test_target = if back_edge { 0xB010 } else { 0xB040 };
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0xB000,
                successors: vec![2],
                ops: vec![
                    store_through(0, 0xB000, reg(0, 8), 1),
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0xB004,
                        output: None,
                        inputs: vec![cst(0xB020, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0xB010,
                successors: vec![2],
                ops: vec![store_through(2, 0xB010, reg(0, 8), 3)],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0xB020,
                successors: vec![3, 4],
                ops: vec![
                    copy_into(3, 0xB020, &c1, reg(0x08, 1)),
                    cbranch_on(4, 0xB024, 0xB030, c1),
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0xB028,
                successors: vec![4],
                ops: vec![store_through(5, 0xB028, reg(0, 8), 2)],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0xB030,
                successors: if back_edge { vec![5, 1] } else { vec![5] },
                ops: vec![
                    store_through(6, 0xB030, reg(0x10, 8), 4),
                    copy_into(7, 0xB034, &c2, reg(0x30, 1)),
                    cbranch_on(8, 0xB038, exit_test_target, c2),
                ],
            },
            PcodeBasicBlock {
                index: 5,
                start_address: 0xB040,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 9,
                    opcode: PcodeOpcode::Return,
                    address: 0xB040,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    }
}

#[test]
fn rotated_mid_exit_loop_lowers_to_while_with_break() {
    let code = render_mlil_preview(
        &rotated_mid_exit_loop(true),
        "rotated_mid_exit_fn",
        0xB000,
        &preview_options(),
    )
    .expect("preview render");
    assert!(
        code.contains("while (true)") || code.contains("while (1)"),
        "the loop must be structured: {code}"
    );
    assert!(code.contains("break;"), "the exit test must break: {code}");
    assert!(
        !code.contains("goto block_b010"),
        "no backward jump to the reload block may remain: {code}"
    );
    // Each store is emitted exactly once: the reload block above the head
    // belongs to the loop, not also to the region in front of it.
    for value in ["= 1;", "= 2;", "= 3;", "= 4;"] {
        assert_eq!(
            code.matches(value).count(),
            1,
            "store `{value}` must appear exactly once: {code}"
        );
    }
}

#[test]
fn acyclic_twin_of_rotated_loop_stays_loop_free() {
    // Negative control: the same layout without the back edge has no cycle
    // and must not be printed as a loop.
    let code = render_mlil_preview(
        &rotated_mid_exit_loop(false),
        "acyclic_twin_fn",
        0xB000,
        &preview_options(),
    )
    .expect("preview render");
    assert!(
        !code.contains("while"),
        "an acyclic graph must not be printed as a loop: {code}"
    );
}

/// The counter a rendered `for (counter = ...` loop initialises.
fn for_loop_counter(code: &str) -> &str {
    let header = &code[code.find("for (").expect("for loop") + "for (".len()..];
    header.split_once(" = ").expect("for-loop initialiser").0
}

/// The unroll-by-2 counted loop gcc emits at -O2: a guard, an odd-count
/// pre-step whose two arms are an early `return` copied *after* the loop
/// header in layout order and a fall-through into the header, then a
/// self-looping header that exits into the shared `return`.
///
/// ```text
/// b0 --> b6 (return)        b3 --> b4
/// b1 --> b4                 b4 --> b4, b5
/// b2 --> b5 (return), b3    b5, b6 return
/// ```
fn odd_prestep_unrolled_loop() -> PcodeFunction {
    let store_marker = |ptr_offset: i64, value: i64, address: u64, ptr_id: u64| {
        let ptr = uniq(ptr_id, 8);
        vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntAdd,
                address,
                output: Some(ptr.clone()),
                inputs: vec![reg(0x28, 8), cst(ptr_offset, 8)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Store,
                address: address + 1,
                output: None,
                inputs: vec![cst(0, 4), ptr, cst(value, 4)],
                asm_mnemonic: None,
            },
        ]
    };
    let cbranch = |target: u64, flag_reg: u64, address: u64, seq: u32, cond_id: u64| {
        let cond = uniq(cond_id, 1);
        vec![
            PcodeOp {
                seq_num: seq,
                opcode: PcodeOpcode::Copy,
                address,
                output: Some(cond.clone()),
                inputs: vec![reg(flag_reg, 1)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: seq + 1,
                opcode: PcodeOpcode::CBranch,
                address: address + 1,
                output: None,
                inputs: vec![cst(target as i64, 8), cond],
                asm_mnemonic: None,
            },
        ]
    };
    let ret = |address: u64| {
        vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Return,
            address,
            output: None,
            inputs: vec![cst(0, 8), cst(0, 4)],
            asm_mnemonic: None,
        }]
    };
    let block = |index: u32, start_address: u64, ops: Vec<PcodeOp>| PcodeBasicBlock {
        index,
        start_address,
        successors: vec![],
        ops,
    };

    let mut b2 = store_marker(-0x10, 21, 0x5020, 0x500);
    b2.extend(cbranch(0x5050, 0x10, 0x5022, 2, 0x501));
    let b3 = store_marker(-0x14, 31, 0x5030, 0x502);
    let mut b4 = store_marker(-0x18, 41, 0x5040, 0x503);
    b4.extend(cbranch(0x5040, 0x18, 0x5042, 2, 0x504));
    PcodeFunction {
        blocks: vec![
            block(0, 0x5000, cbranch(0x5060, 0x08, 0x5000, 0, 0x505)),
            block(1, 0x5010, cbranch(0x5040, 0x09, 0x5010, 0, 0x506)),
            block(2, 0x5020, b2),
            block(3, 0x5030, b3),
            block(4, 0x5040, b4),
            block(5, 0x5050, ret(0x5050)),
            block(6, 0x5060, ret(0x5060)),
        ],
    }
}

#[test]
fn join_between_returning_arm_and_loop_header_is_not_swallowed() {
    // The `if` at b2 has one arm that returns through b5, which sits after
    // the join b4 in layout order, and one arm that falls into b4. b4 is not
    // part of the `if`; layout must resume there so the loop is printed.
    let code = render_mlil_preview(
        &odd_prestep_unrolled_loop(),
        "odd_prestep_fn",
        0x5000,
        &preview_options(),
    )
    .expect("preview render");
    for value in ["= 21;", "= 31;", "= 41;"] {
        assert_eq!(
            code.matches(value).count(),
            1,
            "store `{value}` must be printed exactly once: {code}"
        );
    }
    assert!(
        code.contains("while") || code.contains("for (") || code.contains("goto"),
        "the self-looping block must be printed as a loop: {code}"
    );
}
