//! For-loop recovery (counter, body branch, continue, non-last update).

use super::*;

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

/// The counter a rendered `for (counter = ...` loop initialises.
fn for_loop_counter(code: &str) -> &str {
    let header = &code[code.find("for (").expect("for loop") + "for (".len()..];
    header.split_once(" = ").expect("for-loop initialiser").0
}
