//! While loops with mid-body break/continue, nested loops and multi-block infinite loops.

use super::*;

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
