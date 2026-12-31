use super::super::test_support::*;
use super::*;

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn lhs_var(stmt: &PreHirStmt) -> Option<&str> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => Some(name.as_str()),
        _ => None,
    }
}

fn expr_var(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => Some(name.as_str()),
        PreHirExpr::Cast { expr, .. } => expr_var(expr),
        _ => None,
    }
}

fn expr_contains_shr(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            ..
        } => true,
        PreHirExpr::Binary { lhs, rhs, .. } => expr_contains_shr(lhs) || expr_contains_shr(rhs),
        PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } => expr_contains_shr(expr),
        PreHirExpr::Call { args, .. } => args.iter().any(expr_contains_shr),
        PreHirExpr::Load { ptr, .. } => expr_contains_shr(ptr),
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            expr_contains_shr(base)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_contains_shr(base) || expr_contains_shr(index)
        }
        PreHirExpr::AggregateCopy { src, .. } => expr_contains_shr(src),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_shr(cond) || expr_contains_shr(then_expr) || expr_contains_shr(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

/// The writers the loop-carried read lookup tries are exactly the ops whose
/// output is the read storage or aliases it, in `(block, op)` order, and a
/// fork reads the list its original built.
#[test]
fn alias_writers_are_the_ops_whose_output_aliases_the_read() {
    let (rax, eax, ax, rcx) = (reg(0x00, 8), reg(0x00, 4), reg(0x00, 2), reg(0x08, 8));
    let write = |seq, output: &Varnode| {
        op(
            seq,
            PcodeOpcode::Copy,
            Some(output.clone()),
            vec![constant(1)],
        )
    };
    let blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                write(0, &rcx),
                write(1, &rax),
                op(2, PcodeOpcode::Copy, Some(varnode(0x10)), vec![rax.clone()]),
                write(3, &ax),
            ],
        ),
        block_at(0x1010, 1, vec![write(4, &eax), write(5, &rcx)]),
        block_at(
            0x1020,
            2,
            vec![op(6, PcodeOpcode::Return, None, vec![]), write(7, &rax)],
        ),
    ];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let mut distinct = std::collections::BTreeSet::new();
    for read in [&rax, &eax, &ax, &rcx, &reg(0x40, 8)] {
        let key = VarnodeKey::from(read);
        let mut expected = Vec::new();
        for (block_idx, block) in pcode.blocks.iter().enumerate() {
            for (op_idx, candidate) in block.ops.iter().enumerate() {
                if candidate.output.as_ref().is_some_and(|out| {
                    builder.varnode_aliases_value(out, read) || VarnodeKey::from(out) == key
                }) {
                    expected.push((block_idx, op_idx));
                }
            }
        }
        assert_eq!(
            &*builder.alias_writers(read),
            expected.as_slice(),
            "{read:?}"
        );
        distinct.insert(expected);
    }
    // A wide write aliases a narrow read and not the other way round, so the
    // lists above differ by read width, and one read has no writer at all.
    assert!(distinct.len() >= 4, "{distinct:?}");
    assert_eq!(&*builder.alias_writers(&rcx), &[(0, 0), (1, 1)]);
    assert!(builder.alias_writers(&reg(0x40, 8)).is_empty());

    let fork = builder.clone();
    assert!(std::rc::Rc::ptr_eq(
        &builder.alias_writers(&rax),
        &fork.alias_writers(&rax)
    ));
}

#[test]
fn loop_carried_register_update_reuses_prior_binding_and_param() {
    let rax = reg(0x00, 8);
    let rcx = reg(0x08, 8);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(0)]),
                // Dummy read of param_1 register rcx to establish param arity at entry
                op(
                    99,
                    PcodeOpcode::Copy,
                    Some(varnode(0x99)),
                    vec![rcx.clone()],
                ),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(rax.clone()),
                    vec![rax.clone(), constant(1)],
                ),
                op(
                    3,
                    PcodeOpcode::IntAdd,
                    Some(rcx.clone()),
                    vec![rcx.clone(), constant(4)],
                ),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(0x1020, 2, vec![op(5, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let preheader = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    let init_name = lhs_var(&preheader[0]).expect("preheader init binding");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some(init_name)),
        "loop-carried accumulator update should reuse the preheader binding: {loop_body:?}"
    );
    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "loop-carried parameter register update should assign back to the parameter: {loop_body:?}"
    );
}

#[test]
fn win64_ecx_self_loop_without_preheader_uses_param_1() {
    // Replicates the find_first_set_bit pattern: ECX is the first parameter on
    // Windows x64 (param_1 = RCX). The loop has NO preheader that initialises ECX
    // — ECX comes directly from the caller. The loop body right-shifts ECX by 1
    // and then branches back to itself or exits.
    // Expected: the loop-carried update should bind to "param_1", not a new xVar.
    let ecx = reg(0x08, 4);
    let cond = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntRight,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(1)],
                ),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1000), cond]),
            ],
        ),
        block_at(0x1010, 1, vec![op(2, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![0, 1];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "ECX self-loop without preheader should bind to param_1: {loop_body:?}"
    );
}

#[test]
fn win64_ecx_self_loop_with_external_pred_uses_param_1() {
    // Replicates find_first_set_bit more closely:
    //   block_0 (entry): reads ECX but doesn't write it, falls through to block_1
    //   block_1 (loop): ECX >>= 1, CBranch back to block_1 OR exit to block_2
    // block_1 has TWO predecessors: block_0 (external) and block_1 (self).
    // The explicit-merge synthesizer sees 2 preds and may create an xVar phi.
    // Expected: the loop body should still use "param_1" for ECX, not a new xVar.
    let ecx = reg(0x08, 4);
    let unique_out = varnode(0x20); // some output written by block_0's read of ECX
    let cond = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // reads ECX (param_1) but does not write ECX
                op(
                    0,
                    PcodeOpcode::IntAnd,
                    Some(unique_out),
                    vec![ecx.clone(), ecx.clone()],
                ),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::IntRight,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(1)],
                ),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        ),
        block_at(0x1020, 2, vec![op(4, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let _ = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "ECX loop-carried with external predecessor should use param_1: {loop_body:?}"
    );
}

#[test]
fn win64_ecx_zext_then_shr_self_loop_uses_param_1() {
    // Replicates the exact find_first_set_bit bug in a SINGLE self-loop block:
    //   block_0 (entry): just falls through — no ops that write ECX/RCX
    //   block_1 (self-loop): IntZExt ECX→RCX, then IntRight ECX,1→ECX, then CBranch back
    // The IntZExt creates a size=8 RCX binding. The IntRight is size=4 ECX.
    // Without the fix, the RCX binding hijacks ECX via varnode_key_may_alias_output,
    // causing IntRight to read xVar... instead of param_1.
    let ecx = reg(0x08, 4);
    let rcx = reg(0x08, 8);
    let cond = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // Dummy read of param_1 register ecx to establish param arity at entry
                op(
                    99,
                    PcodeOpcode::Copy,
                    Some(varnode(0x99)),
                    vec![ecx.clone()],
                ),
                op(0, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                // IntZExt ECX → RCX (size=8 binding — must NOT hijack the following ECX update)
                op(
                    1,
                    PcodeOpcode::IntZExt,
                    Some(rcx.clone()),
                    vec![ecx.clone()],
                ),
                // IntRight ECX, 1 → ECX (size=4 — the real loop-carried update)
                op(
                    2,
                    PcodeOpcode::IntRight,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(1)],
                ),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        ),
        block_at(0x1020, 2, vec![op(4, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let _ = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("entry lowering");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "ECX IntRight after IntZExt RCX in same block should still bind to param_1, not hijacked xVar: {loop_body:?}"
    );
}

#[test]
fn win64_ecx_intzext_and_shr_in_loop_body_uses_param_1() {
    // Exact replica of find_first_set_bit pattern:
    //   block_0 (entry): fallthrough to block_1
    //   block_1 (loop body): IntRight ECX→ECX, IntZExt ECX→RCX, CBranch back
    // The IntZExt is INSIDE the loop body (not entry). This used to create
    // an explicit-merge binding for RCX (size=8) that hijacked ECX (size=4).
    let ecx = reg(0x08, 4);
    let rcx = reg(0x08, 8);
    let cond = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // Dummy read of param_1 register ecx to establish param arity at entry
                op(
                    99,
                    PcodeOpcode::Copy,
                    Some(varnode(0x99)),
                    vec![ecx.clone()],
                ),
                op(0, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                // IntRight ECX, 1 → ECX (the real loop-carried update)
                op(
                    1,
                    PcodeOpcode::IntRight,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(1)],
                ),
                // IntZExt ECX → RCX (temporary cast inside loop)
                op(
                    2,
                    PcodeOpcode::IntZExt,
                    Some(rcx.clone()),
                    vec![ecx.clone()],
                ),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        ),
        block_at(0x1020, 2, vec![op(4, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let _ = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("entry lowering");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "ECX IntRight with IntZExt RCX inside same loop body should bind to param_1: {loop_body:?}"
    );
}

#[test]
fn loop_carried_pointer_advance_not_hijacked_by_load_address_role() {
    // Replica of `list_sum`'s `cur = cur->next` pattern: the loop body first
    // reads *param_1 (registering "param_1" as a load-address binding, since
    // it's the pointer used to address a load), then reloads the next-node
    // pointer from *(param_1 + 8) and copies it back into param_1 -- the
    // pointer advance that must keep the function from looping forever.
    //
    // Before the fix, `materialized_lhs_conflicts_with_load_address_role`
    // saw "param_1" as a load-address binding, the RHS as load-derived, and
    // the RHS's raw p-code type as a plain integer (`Node *` isn't
    // recognized as `Ptr` this early), and forced the advance into a fresh,
    // unused temp -- silently dropping the pointer update entirely.
    let param_1 = reg(0x08, 8);
    let value_temp = varnode(0x2100);
    let addr_temp = varnode(0x2200);
    let next_temp = varnode(0x2300);
    let cond = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    99,
                    PcodeOpcode::Copy,
                    Some(varnode(0x99)),
                    vec![param_1.clone()],
                ),
                op(0, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                // value = *param_1 (establishes the load-address binding)
                op(
                    1,
                    PcodeOpcode::Load,
                    Some(value_temp.clone()),
                    vec![constant(0), param_1.clone()],
                ),
                // addr = param_1 + 8
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(addr_temp.clone()),
                    vec![param_1.clone(), constant(8)],
                ),
                // next = *addr (plain-integer-typed load of the next pointer)
                op(
                    3,
                    PcodeOpcode::Load,
                    Some(next_temp.clone()),
                    vec![constant(0), addr_temp.clone()],
                ),
                // param_1 = next -- the pointer advance under test
                op(
                    4,
                    PcodeOpcode::Copy,
                    Some(param_1.clone()),
                    vec![next_temp.clone()],
                ),
                op(5, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        ),
        block_at(0x1020, 2, vec![op(6, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let _ = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("entry lowering");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "pointer advance (param_1 = *(param_1 + 8)) must be materialized under \
         the stable param_1 name, not dropped into an unused fresh temp: {loop_body:?}"
    );
}

#[test]
fn loop_carried_register_update_does_not_promote_prior_defined_abi_scratch() {
    let rdx = reg(0x10, 8);
    let mut blocks = vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(rdx.clone()), vec![constant(5)]),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(rdx.clone()),
                vec![rdx.clone(), constant(1)],
            ),
            op(2, PcodeOpcode::Branch, None, vec![constant(0x1000)]),
        ],
    )];
    blocks[0].successors = vec![0];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });

    let name = builder.loop_carried_output_binding_name(
        &pcode.blocks[0],
        1,
        &pcode.blocks[0].ops[1],
        &rdx,
    );

    assert_ne!(
        name.as_deref(),
        Some("param_2"),
        "prior-defined ABI scratch should not be promoted to param_2: {name:?}"
    );
    // Hardware register identity is allowed so self-reads keep loop-carried
    // accumulation (`rdx = rdx + 1`) instead of folding the pre-loop constant.
    if let Some(name) = name.as_deref() {
        assert!(
            matches!(name, "rdx" | "edx" | "rax" | "eax"),
            "expected hardware register binding, got {name}"
        );
    }
}

#[test]
fn loop_carried_update_reuses_post_loop_join_binding() {
    let rdx = reg(0x10, 8);
    let rax = reg(0x00, 8);
    let blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(
                0,
                PcodeOpcode::Copy,
                Some(rdx.clone()),
                vec![constant(0)],
            )],
        ),
        block_at(0x1010, 1, vec![]),
        block_at(
            0x1020,
            2,
            vec![op(
                1,
                PcodeOpcode::IntAdd,
                Some(rdx.clone()),
                vec![rdx.clone(), constant(1)],
            )],
        ),
        block_at(0x1030, 3, vec![]),
        block_at(
            0x1040,
            4,
            vec![op(2, PcodeOpcode::Copy, Some(rax), vec![rdx.clone()])],
        ),
        block_at(
            0x1050,
            5,
            vec![op(
                3,
                PcodeOpcode::Copy,
                Some(rdx.clone()),
                vec![constant(7)],
            )],
        ),
        block_at(
            0x1060,
            6,
            vec![op(
                4,
                PcodeOpcode::Copy,
                Some(rdx.clone()),
                vec![constant(9)],
            )],
        ),
    ];

    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.successors = vec![
        vec![1, 5], // entry -> loop head or the alternate incoming path
        vec![2],    // loop head -> update
        vec![4, 1], // exit first for the use scan, then the backedge
        vec![],
        vec![],
        vec![4, 6],
        vec![4],
    ];
    builder.predecessors = vec![
        vec![],
        vec![0, 2],
        vec![1],
        vec![],
        vec![2, 5, 6],
        vec![0],
        vec![5],
    ];
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![2],
        body: vec![1, 2],
        exit_idx: Some(4),
        all_exits: vec![4],
    }];
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    let name = builder.loop_carried_output_binding_name(
        &pcode.blocks[2],
        0,
        &pcode.blocks[2].ops[0],
        &rdx,
    );
    assert!(
        name.is_some(),
        "a proven loop update reaching a complete join must receive a binding"
    );
    assert_ne!(
        name.as_deref(),
        Some("param_2"),
        "the ABI-capable but entry-unowned RDX slot is not a formal parameter"
    );
    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(4, VarnodeKey::from(&rdx))),
        name.as_ref(),
        "the loop update and post-loop join must share one binding"
    );
}

#[test]
fn loop_carried_gpr32_update_with_prior_wide_def_does_not_rebind_param() {
    let r8 = reg(0x80, 8);
    let r8d = reg(0x80, 4);
    let rax = reg(0x00, 8);
    let rdx = reg(0x10, 8);
    let mut blocks = vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(r8.clone()), vec![rdx]),
            op(
                1,
                PcodeOpcode::IntSub,
                Some(r8.clone()),
                vec![r8.clone(), rax],
            ),
            op(
                2,
                PcodeOpcode::IntAnd,
                Some(r8d.clone()),
                vec![r8d.clone(), constant(4)],
            ),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1000)]),
        ],
    )];
    blocks[0].successors = vec![0];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("loop body lowering");

    assert!(
        !loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_3")),
        "R8D mask derived from a prior R8 temp must not mutate param_3: {loop_body:?}"
    );
    let mask_stmt = loop_body
        .iter()
        .find(|stmt| lhs_var(stmt).is_some() && format!("{stmt:?}").contains("Const(4"))
        .expect("materialized R8D mask");
    assert_eq!(
        lhs_var(mask_stmt),
        loop_body.iter().find_map(lhs_var),
        "R8D mask should keep the prior wide materialized binding instead of creating a fresh narrow temp: {loop_body:?}"
    );
}

#[test]
fn loop_carried_register_update_reuses_wide_prior_for_gpr32_update() {
    let rax = reg(0x00, 8);
    let eax = reg(0x00, 4);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rax), vec![constant(0)]),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(eax.clone()),
                    vec![eax, constant(1)],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let preheader = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    let init_name = lhs_var(&preheader[0]).expect("preheader init binding");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some(init_name)),
        "32-bit loop update should reuse the 64-bit zero initializer binding: {loop_body:?}"
    );
}

#[test]
fn loop_carried_update_reserves_internal_abi_seed_before_formal_fallback() {
    let r9d = reg(0x88, 4);
    let r9 = reg(0x88, 8);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // Establish R9D as an incoming ABI slot, then overwrite it in
                // the entry path before the loop begins.
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(varnode(0x200)),
                    vec![r9d.clone()],
                ),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::IntXor,
                    Some(r9d.clone()),
                    vec![r9d.clone(), r9d.clone()],
                ),
                op(3, PcodeOpcode::IntZExt, Some(r9.clone()), vec![r9d.clone()]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    5,
                    PcodeOpcode::IntAdd,
                    Some(r9.clone()),
                    vec![r9.clone(), Varnode::constant(1, 8)],
                ),
                op(6, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(7, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    blocks[2].successors = vec![2, 3];
    blocks[3].successors = vec![];

    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    let name = builder
        .loop_carried_output_binding_name(&pcode.blocks[2], 0, &pcode.blocks[2].ops[0], &r9)
        .expect("the proven R9 update should receive a carrier");
    assert_ne!(
        name, "param_4",
        "an entry-overwritten ABI slot must use its internal seed, not the formal"
    );
    assert!(
        name.starts_with("uVar") || name.starts_with("iVar") || name.starts_with("xVar"),
        "the internal zero seed should receive a private carrier, got {name}"
    );
    assert_eq!(
        builder
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(&r9d, &pcode.blocks[1].ops[0])),
        Some(&name),
        "the narrow internal seed must share the reserved carrier"
    );
    assert_eq!(
        builder
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(&r9, &pcode.blocks[1].ops[1])),
        Some(&name),
        "the widened seed must share the reserved carrier"
    );
}

#[test]
fn loop_carried_narrow_simd_update_reuses_wide_seed_carrier() {
    let xmm1 = reg(0x1240, 16);
    let xmm1_lane = reg(0x1240, 4);
    let addend = reg(0x1200, 4);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntXor,
                    Some(xmm1.clone()),
                    vec![xmm1.clone(), xmm1.clone()],
                ),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::FloatAdd,
                    Some(xmm1_lane.clone()),
                    vec![xmm1_lane.clone(), addend],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1];

    let pcode = pcode_function(blocks);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });

    let name = builder
        .loop_carried_output_binding_name(&pcode.blocks[1], 0, &pcode.blocks[1].ops[0], &xmm1_lane)
        .expect("the proven SIMD lane update should receive a carrier");
    assert_ne!(
        name, "xmm1_da",
        "a narrow lane update must not fall back to a fresh hardware lane"
    );
    assert_eq!(
        builder
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(&xmm1, &pcode.blocks[0].ops[0])),
        Some(&name),
        "the lane update must reuse the wider seed definition's carrier"
    );
}

/// A loop latch can be lowered before its preheader definition has been
/// materialized.  The scalar-SSA phi still identifies the preheader value,
/// so the latch must reserve the ordinary temporary binding for that
/// definition instead of falling back to the ABI register name.  This is the
/// shape behind a self-cleared Windows x64 argument register reused as a loop
/// cursor: the slot is ABI-capable, but entry arity has already proved it is
/// not a formal parameter.
#[test]
fn loop_phi_reserves_unmaterialized_entry_binding_for_unproven_abi_slot() {
    let rcx = reg(0x08, 8);
    let rdx = reg(0x10, 8);
    let r9d = reg(0x88, 4);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // Establish only the first two Windows x64 parameter slots.
                op(
                    0,
                    PcodeOpcode::IntAnd,
                    Some(varnode(0x200)),
                    vec![rcx.clone(), rcx],
                ),
                op(
                    1,
                    PcodeOpcode::IntAnd,
                    Some(varnode(0x208)),
                    vec![rdx.clone(), rdx],
                ),
                // The R9D slot is initialized in the entry block, not read as
                // an incoming parameter.
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(r9d.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                // The loop head consumes the incoming phi value before any
                // redefinition, making the latch value a genuine carrier.
                op(
                    4,
                    PcodeOpcode::IntEqual,
                    Some(varnode(0x210)),
                    vec![r9d.clone(), Varnode::constant(0, 4)],
                ),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    6,
                    PcodeOpcode::Copy,
                    Some(r9d.clone()),
                    vec![Varnode::constant(7, 4)],
                ),
                op(7, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(8, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    blocks[2].successors = vec![1, 3];
    blocks[3].successors = vec![];

    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let entry_key = MaterializedVarnodeKey::new(&r9d, &pcode.blocks[0].ops[2]);
    assert!(
        !builder.materialized_vns.contains_key(&entry_key),
        "the regression must exercise latch-first lowering"
    );

    let name = builder
        .loop_head_phi_latch_binding_name(&pcode.blocks[2], 0, &r9d)
        .expect("latch phi should reserve the entry binding");
    assert!(
        name.starts_with("uVar") || name.starts_with("xVar"),
        "an unproven ABI slot must use a private temporary, got {name}"
    );
    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(0, VarnodeKey::from(&r9d))),
        Some(&name),
        "the reserved entry binding must be visible to later preheader materialization"
    );
}

/// A narrow read/modify/write can feed the loop-head phi through an adjacent
/// wider alias (`R9D = R9D + 1; R9 = zext(R9D)`).  Binding the narrow output to
/// the hardware lane loses the loop carrier when scalar SSA attaches the phi
/// to the wider definition; the alias proof must thread both definitions onto
/// the same reserved entry binding.
#[test]
fn loop_phi_threads_narrow_update_through_widened_alias() {
    let rcx = reg(0x08, 8);
    let rdx = reg(0x10, 8);
    let r9d = reg(0x88, 4);
    let r9 = reg(0x88, 8);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntAnd,
                    Some(varnode(0x220)),
                    vec![rcx.clone(), rcx],
                ),
                op(
                    1,
                    PcodeOpcode::IntAnd,
                    Some(varnode(0x228)),
                    vec![rdx.clone(), rdx],
                ),
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(r9d.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op(3, PcodeOpcode::IntZExt, Some(r9.clone()), vec![r9d.clone()]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    5,
                    PcodeOpcode::IntEqual,
                    Some(varnode(0x230)),
                    vec![r9.clone(), Varnode::constant(0, 8)],
                ),
                op(6, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    7,
                    PcodeOpcode::IntAdd,
                    Some(r9d.clone()),
                    vec![r9d.clone(), Varnode::constant(1, 4)],
                ),
                op(8, PcodeOpcode::IntZExt, Some(r9.clone()), vec![r9d.clone()]),
                op(9, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(10, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    blocks[2].successors = vec![1, 3];
    blocks[3].successors = vec![];

    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    let name = builder
        .loop_carried_output_binding_name(&pcode.blocks[2], 0, &pcode.blocks[2].ops[0], &r9d)
        .expect("narrow loop update should inherit the widened phi carrier");
    assert!(
        name.starts_with("uVar") || name.starts_with("xVar"),
        "unproven ABI slot must not fall back to the hardware lane, got {name}"
    );
}

/// The entry arm can define a narrow register and immediately widen it before
/// the inner loop head reads only the low byte. If the latch is inspected
/// first, the phi's entry operand is the widening op, but its logical binding
/// belongs to the narrow seed. The widening op and the seed must therefore
/// reserve one name before either block is lowered normally.
#[test]
fn loop_phi_entry_widening_reuses_narrow_seed_binding() {
    let r8b = reg(0x80, 1);
    let r8d = reg(0x80, 4);
    let r8 = reg(0x80, 8);
    let condition = varnode(0x400);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(r8d.clone()),
                    vec![Varnode::constant(7, 4)],
                ),
                op(1, PcodeOpcode::IntZExt, Some(r8.clone()), vec![r8d.clone()]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    3,
                    PcodeOpcode::IntEqual,
                    Some(condition.clone()),
                    vec![r8b.clone(), Varnode::constant(7, 1)],
                ),
                op(
                    4,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1020), condition],
                ),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    5,
                    PcodeOpcode::Copy,
                    Some(r8d.clone()),
                    vec![Varnode::constant(8, 4)],
                ),
                op(6, PcodeOpcode::IntZExt, Some(r8.clone()), vec![r8d.clone()]),
                op(7, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(8, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2, 3];
    blocks[2].successors = vec![1];
    blocks[3].successors = vec![];

    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    // Force the same latch-first order that exposed the real materialization
    // defect. The phi is attached to the wide latch output, while the
    // logical entry seed is the earlier narrow definition.
    let name = builder
        .loop_head_phi_latch_binding_name(&pcode.blocks[2], 1, &r8)
        .expect("widened latch output should have a loop-head phi binding");
    assert!(
        name.starts_with("uVar") || name.starts_with("xVar"),
        "the unproven ABI slot must use a private scalar binding, got {name}"
    );

    let entry_narrow_key = MaterializedVarnodeKey::new(&r8d, &pcode.blocks[0].ops[0]);
    let entry_wide_key = MaterializedVarnodeKey::new(&r8, &pcode.blocks[0].ops[1]);
    assert_eq!(
        builder.materialized_vns.get(&entry_narrow_key),
        Some(&name),
        "the phi entry reservation must also cover the narrow seed definition"
    );
    assert_eq!(
        builder.materialized_vns.get(&entry_wide_key),
        Some(&name),
        "the widening entry definition must share the narrow seed binding"
    );
}

#[test]
fn loop_carried_proof_rejects_register_phase_killed_before_backedge() {
    let edx = reg(0x8, 4);
    let observed = varnode(0x180);
    let mut blocks = vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(observed), vec![edx.clone()]),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(edx.clone()),
                vec![edx.clone(), constant(1)],
            ),
            op(2, PcodeOpcode::Copy, Some(edx.clone()), vec![constant(7)]),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1000)]),
        ],
    )];
    blocks[0].successors = vec![0];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .prove_loop_carried_register_update(0, 1, &edx)
            .is_none(),
        "a register phase killed before the latch must not receive a stable loop binding"
    );
    assert!(
        builder
            .prove_loop_carried_register_update(0, 2, &edx)
            .is_none(),
        "a later phase whose input was already killed must not inherit the prior iteration"
    );
}

#[test]
fn loop_carried_proof_accepts_exact_self_loop_definition() {
    let edx = reg(0x8, 4);
    let mut blocks = vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(edx.clone()),
                vec![edx.clone(), constant(1)],
            ),
            op(1, PcodeOpcode::Branch, None, vec![constant(0x1000)]),
        ],
    )];
    blocks[0].successors = vec![0];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let proof = builder
        .prove_loop_carried_register_update(0, 0, &edx)
        .expect("self-reading latch definition should have a carried proof");
    assert_eq!(proof.definition_site(), (0, 0));
    assert_eq!(proof.loop_head(), 0);
}

/// Byte accumulator loop: `xor eax,eax; L: add al,[ptr]; movzx eax,al; ptr++; jnz L`.
/// The size-1 `al` self-update must be loop-carried so the add is not folded to
/// a plain load (last-byte-only collapse).
#[test]
fn loop_carried_byte_accumulator_with_movzx_preserves_add() {
    // x86 register layout: EAX@0 size4, AL@0 size1, EDX@0x10 size4
    let eax = reg(0x0, 4);
    let al = reg(0x0, 1);
    let edx = reg(0x10, 4);
    let loaded = varnode(0x170);
    let more = varnode(0x180);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // xor eax,eax seed
                op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(0)]),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                // load byte
                op(
                    2,
                    PcodeOpcode::Load,
                    Some(loaded.clone()),
                    vec![constant(3), edx.clone()],
                ),
                // add al, loaded
                op(
                    3,
                    PcodeOpcode::IntAdd,
                    Some(al.clone()),
                    vec![al.clone(), loaded],
                ),
                // movzx eax, al (value-preserving widen — must not kill carried al)
                op(4, PcodeOpcode::IntZExt, Some(eax.clone()), vec![al.clone()]),
                // ptr++
                op(
                    5,
                    PcodeOpcode::IntAdd,
                    Some(edx.clone()),
                    vec![edx.clone(), constant(1)],
                ),
                // The latch can leave, so the sum reaches the return and is
                // observable: a loop that never exits has nothing to keep.
                op(
                    6,
                    PcodeOpcode::IntNotEqual,
                    Some(more.clone()),
                    vec![edx.clone(), constant(0)],
                ),
                op(7, PcodeOpcode::CBranch, None, vec![constant(0x1010), more]),
            ],
        ),
        // Exit successor so the latch is a proper loop tail (not an infinite SCC only).
        block_at(
            0x1020,
            2,
            vec![op(8, PcodeOpcode::Return, None, vec![eax.clone()])],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        PreviewBuilder::is_loop_carried_register_update_candidate(&al),
        "size-1 AL must be a loop-carried candidate"
    );
    assert!(
        !builder.loop_bodies.is_empty(),
        "synthetic CFG must identify a loop body"
    );
    // op_idx is the in-block vector index (Load=0, IntAdd=1, ZExt=2, …), not seq_num.
    let proof = builder
        .prove_loop_carried_register_update(1, 1, &al)
        .expect("byte self-add with passthrough movzx must prove loop-carried");
    assert_eq!(proof.definition_site(), (1, 1));

    let code = crate::midend::orchestrate::builder_names::render_mlil_preview(
        &pcode,
        "byte_accum",
        0x1000,
        &options,
    )
    .expect("render byte accumulator");
    // Must keep a self-update / accumulate form — not `al = *mem` alone.
    let collapsed_to_load_only = code.lines().any(|l| {
        let t = l.trim();
        t.starts_with("al = *") && !t.contains('+')
    });
    assert!(
        !collapsed_to_load_only,
        "must not collapse to bare `al = *mem` without add:\n{code}"
    );
    assert!(
        code.contains('+') || code.contains("+= "),
        "expected AL/byte accumulation in loop body:\n{code}"
    );
}

/// Binding priority: stack-param seed must win over anonymous merge temps so
/// IntRight writeback stays on the same name as loop-header reads.
#[test]
fn loop_carried_stack_param_seed_preferred_over_anonymous_merge_temp() {
    // Prove that when a loop-carried IntRight has a stack-param seed, the
    // binding name is the formal param (not a fresh uVar). Covered end-to-end
    // by decompiling the m32 O2 control_flow binary; this unit checks the
    // lower-block shape that previously lost `>>= 1`.
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let zf = reg(0x206, 1);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntXor,
                    Some(edx.clone()),
                    vec![edx.clone(), edx.clone()],
                ),
                // Non-constant seed so constant folding cannot erase the loop.
                op(
                    1,
                    PcodeOpcode::Load,
                    Some(eax.clone()),
                    vec![constant(3), reg(0x14, 4)],
                ),
                op(
                    2,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![eax.clone(), constant(0)],
                ),
                op(
                    3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1030), zf.clone()],
                ),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(4, PcodeOpcode::Copy, Some(ecx.clone()), vec![eax.clone()]),
                op(
                    5,
                    PcodeOpcode::IntAnd,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(1)],
                ),
                op(
                    6,
                    PcodeOpcode::IntAdd,
                    Some(edx.clone()),
                    vec![edx.clone(), ecx],
                ),
                op(
                    7,
                    PcodeOpcode::IntRight,
                    Some(eax.clone()),
                    vec![eax.clone(), constant(1)],
                ),
                op(
                    8,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![eax.clone(), constant(0)],
                ),
                op(9, PcodeOpcode::BoolNegate, Some(varnode(0x50)), vec![zf]),
                op(
                    10,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1010), varnode(0x50)],
                ),
            ],
        ),
        block_at(
            0x1030,
            2,
            vec![
                op(11, PcodeOpcode::Copy, Some(eax.clone()), vec![edx]),
                op(12, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.is_64bit = false;
    options.pointer_size = 4;
    options.pe_x64_only = false;
    options.calling_convention = CallingConvention::X86_32;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let _entry = builder.lower_block_stmts(&pcode.blocks[0]).expect("entry");
    let loop_body = builder.lower_block_stmts(&pcode.blocks[1]).expect("loop");

    let shr_stmt = loop_body.iter().find(|s| {
        matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr | PreHirBinaryOp::Sar,
                    ..
                },
                ..
            }
        )
    });
    assert!(
        shr_stmt.is_some(),
        "expected IntRight assignment in loop body: {loop_body:?}"
    );
    if let Some(PreHirStmt::Assign {
        lhs: PreHirLValue::Var(ind),
        rhs: PreHirExpr::Binary { lhs: a, .. },
        ..
    }) = shr_stmt
    {
        assert!(
            matches!(a.as_ref(), PreHirExpr::Var(name) if name == ind),
            "shift must be self-update on the induction binding, got {shr_stmt:?}"
        );
        // Prefer formal/stable names over pure anonymous temps when possible.
        assert!(
            !ind.starts_with("uVar")
                || loop_body.iter().any(|s| {
                    matches!(
                        s,
                        PreHirStmt::Assign {
                            lhs: PreHirLValue::Var(name),
                            rhs: PreHirExpr::Var(src),
                            ..
                        } if name == "ecx" && src == ind
                    )
                }),
            "induction binding {ind} should remain readable as loop-carried self-update: {loop_body:?}"
        );
    }
}

/// Size-1 self-loop with trailing ZExt must still prove carried (ZExt is
/// value-preserving and must not kill the narrow definition).
#[test]
fn loop_carried_proof_accepts_byte_self_add_before_zext() {
    let eax = reg(0x0, 4);
    let al = reg(0x0, 1);
    let mut blocks = vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(al.clone()),
                vec![al.clone(), constant(1)],
            ),
            op(1, PcodeOpcode::IntZExt, Some(eax), vec![al.clone()]),
            op(2, PcodeOpcode::Branch, None, vec![constant(0x1000)]),
        ],
    )];
    blocks[0].successors = vec![0];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let proof = builder
        .prove_loop_carried_register_update(0, 0, &al)
        .expect("size-1 self-add before ZExt should prove loop-carried");
    assert_eq!(proof.definition_site(), (0, 0));
}

#[test]
fn loop_carried_backedge_update_reuses_external_header_seed_binding() {
    let rdx = reg(0x10, 8);
    let edx = reg(0x10, 4);
    let rbx = reg(0x18, 8);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rdx.clone()), vec![constant(6)]),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(2, PcodeOpcode::Copy, Some(rbx), vec![rdx.clone()]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    4,
                    PcodeOpcode::IntSub,
                    Some(edx.clone()),
                    vec![edx, constant(2)],
                ),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(6, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    blocks[2].successors = vec![1, 3];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let preheader = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    let init_name = lhs_var(&preheader[0]).expect("preheader init binding");
    let latch = builder
        .lower_block_stmts(&pcode.blocks[2])
        .expect("latch lowering");

    assert!(
        latch.iter().any(|stmt| lhs_var(stmt) == Some(init_name)),
        "backedge update should assign to the external loop-header seed binding: {latch:?}"
    );
    assert!(
        !latch.iter().any(|stmt| lhs_var(stmt) == Some("param_2")),
        "internal ABI register accumulator must not be promoted to param_2: {latch:?}"
    );
}

#[test]
fn aarch64_loop_carried_register_update_reuses_wide_prior_for_w_gpr_update() {
    let x20 = reg(0x40a0, 8);
    let w20 = reg(0x40a0, 4);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(x20), vec![constant(0)]),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(w20.clone()),
                    vec![w20, constant(1)],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::AArch64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let preheader = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    let init_name = lhs_var(&preheader[0]).expect("preheader init binding");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some(init_name)),
        "AArch64 W-register loop update should reuse the X-register initializer binding: {loop_body:?}"
    );
}

#[test]
fn m32_popcount_loop_carries_add_and_shr() {
    // Minimal x86-32 count_bits O2 shape:
    //   entry: edx=0; eax=param seed; if eax==0 exit
    //   loop:  ecx=eax; ecx&=1; edx+=ecx; eax>>=1; if eax!=0 loop
    //   exit:  return edx
    //
    // Invariant: loop-carried IntAdd/IntRight must keep self-reads as the
    // accumulator/induction binding (not Const(0) / fresh temp), so NIR stays
    // `edx = edx + ecx` and `ind = ind >> 1`.
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let zf = reg(0x206, 1);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntXor,
                    Some(edx.clone()),
                    vec![edx.clone(), edx.clone()],
                ),
                // Seed EAX with a prior definition that is NOT a register ABI
                // param (x86-32 stack args). Hardware-register fallback must
                // still keep the IntRight self-update on EAX.
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant(0x55)],
                ),
                op(
                    2,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![eax.clone(), constant(0)],
                ),
                op(
                    3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1030), zf.clone()],
                ),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(4, PcodeOpcode::Copy, Some(ecx.clone()), vec![eax.clone()]),
                op(
                    5,
                    PcodeOpcode::IntAnd,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(1)],
                ),
                op(
                    6,
                    PcodeOpcode::IntAdd,
                    Some(edx.clone()),
                    vec![edx.clone(), ecx.clone()],
                ),
                op(
                    7,
                    PcodeOpcode::IntRight,
                    Some(eax.clone()),
                    vec![eax.clone(), constant(1)],
                ),
                op(
                    8,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![eax.clone(), constant(0)],
                ),
                op(
                    9,
                    PcodeOpcode::BoolNegate,
                    Some(varnode(0x50)),
                    vec![zf.clone()],
                ),
                op(
                    10,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1010), varnode(0x50)],
                ),
            ],
        ),
        block_at(
            0x1030,
            2,
            vec![
                op(11, PcodeOpcode::Copy, Some(eax.clone()), vec![edx.clone()]),
                op(12, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![1, 2];
    blocks[2].successors = vec![];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.is_64bit = false;
    options.pointer_size = 4;
    options.pe_x64_only = false;
    options.calling_convention = CallingConvention::X86_32;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let _entry = builder.lower_block_stmts(&pcode.blocks[0]).expect("entry");
    let loop_body = builder.lower_block_stmts(&pcode.blocks[1]).expect("loop");

    // IntAdd must keep both operands (edx + ecx), not collapse to ecx alone.
    let add_stmt = loop_body.iter().find(|s| {
        matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    ..
                },
                ..
            }
        )
    });
    assert!(
        add_stmt.is_some(),
        "expected loop-carried add assignment, got {loop_body:?}"
    );
    if let Some(PreHirStmt::Assign {
        lhs: PreHirLValue::Var(acc),
        rhs: PreHirExpr::Binary { lhs: a, rhs: b, .. },
        ..
    }) = add_stmt
    {
        assert!(
            matches!(a.as_ref(), PreHirExpr::Var(name) if name == acc)
                && matches!(b.as_ref(), PreHirExpr::Var(_)),
            "add should be self-update acc = acc + bit (not Const(0)+ecx), got {add_stmt:?}"
        );
    }

    // IntRight must assign back into the loop-carried induction register.
    let shr_stmt = loop_body.iter().find(|s| {
        matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr | PreHirBinaryOp::Sar,
                    ..
                },
                ..
            }
        )
    });
    assert!(
        shr_stmt.is_some(),
        "expected loop-carried shift assignment, got {loop_body:?}"
    );
    if let Some(PreHirStmt::Assign {
        lhs: PreHirLValue::Var(ind),
        rhs: PreHirExpr::Binary { lhs: a, .. },
        ..
    }) = shr_stmt
    {
        assert!(
            matches!(a.as_ref(), PreHirExpr::Var(name) if name == ind),
            "shift should be self-update ind = ind >> 1, got {shr_stmt:?}"
        );
    }
}

/// Pointer-scan loop: load address and constant-stride update must share one
/// loop-carried cursor binding — not a frozen preheader copy for the load.
/// Shape: `cursor = base; L: sum += *cursor; cursor += 4; cmp cursor, end; jnz L`.
#[test]
fn loop_pointer_scan_load_and_add_share_cursor_binding() {
    let eax = reg(0x0, 4); // EAX on x86_32
    let edx = reg(0x8, 4); // EDX accumulator
    let tmp = varnode(0x40);
    let cond = varnode(0x41);
    let mut blocks = vec![
        // Preheader: seed cursor and sum.
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant(0x1000)], // stand-in for param base
                ),
                op(1, PcodeOpcode::Copy, Some(edx.clone()), vec![constant(0)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        // Loop body.
        block_at(
            0x1010,
            1,
            vec![
                op(
                    3,
                    PcodeOpcode::Load,
                    Some(tmp.clone()),
                    vec![constant(0), eax.clone()], // space, ptr
                ),
                op(
                    4,
                    PcodeOpcode::IntAdd,
                    Some(edx.clone()),
                    vec![edx.clone(), tmp.clone()],
                ),
                op(
                    5,
                    PcodeOpcode::IntAdd,
                    Some(eax.clone()),
                    vec![eax.clone(), constant(4)],
                ),
                op(
                    6,
                    PcodeOpcode::IntNotEqual,
                    Some(cond.clone()),
                    vec![eax.clone(), constant(0x2000)],
                ),
                op(
                    7,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1010), cond.clone()],
                ),
            ],
        ),
        block_at(0x1020, 2, vec![op(8, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.is_64bit = false;
    options.pointer_size = 4;
    options.pe_x64_only = false;
    options.calling_convention = CallingConvention::X86_32;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let preheader = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader");
    let cursor_init = lhs_var(&preheader[0]).expect("cursor init name");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop body");

    // Find load: edx += *cursor  or  tmp = *cursor
    let load_ptr_name = loop_body.iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            rhs: PreHirExpr::Load { ptr, .. },
            ..
        } => expr_var(ptr).map(|s| s.to_string()),
        PreHirStmt::Assign {
            rhs:
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs,
                    rhs,
                    ..
                },
            ..
        } => {
            // sum = sum + *ptr form
            match (lhs.as_ref(), rhs.as_ref()) {
                (PreHirExpr::Load { ptr, .. }, _) | (_, PreHirExpr::Load { ptr, .. }) => {
                    expr_var(ptr).map(|s| s.to_string())
                }
                _ => None,
            }
        }
        _ => None,
    });
    assert!(
        load_ptr_name.is_some(),
        "expected load through cursor in loop body: {loop_body:?}"
    );
    let load_ptr = load_ptr_name.unwrap();

    // Find pointer stride update: cursor = cursor + 4
    let update = loop_body.iter().find(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(_),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: a,
                    rhs: b,
                    ..
                },
                ..
            } if matches!(b.as_ref(), PreHirExpr::Const(4, _))
                || matches!(a.as_ref(), PreHirExpr::Const(4, _))
        )
    });
    assert!(
        update.is_some(),
        "expected cursor += 4 update: {loop_body:?}"
    );
    let update_name = lhs_var(update.unwrap()).expect("update lhs");

    assert_eq!(
        load_ptr.as_str(),
        update_name,
        "load pointer and stride update must share one loop-carried cursor \
         (frozen preheader base vs unbound update register). \
         load={load_ptr:?} update={update_name:?} preheader_init={cursor_init:?} body={loop_body:?}"
    );
    // Cursor must be the preheader seed binding, or an explicit copy of it
    // into the shared name — never an unbound hardware register alone.
    assert!(
        load_ptr == cursor_init
            || loop_body.iter().any(|s| matches!(
                s,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs: PreHirExpr::Var(src),
                    ..
                } if name.as_str() == load_ptr.as_str() && src.as_str() == cursor_init
            )),
        "cursor must be seeded from preheader init {cursor_init:?}: \
         load={load_ptr:?} body={loop_body:?}"
    );
}

/// A value reloaded at the latch and read, through a narrower lane, at the top
/// of the next iteration (gcc -O1 `check`: `mov eax,'p'` ... `movsx eax,al;
/// sub eax,1; cmp` ... `movzx eax, byte [rcx+key]; test al,al; jnz head`).
/// The head overwrites EAX before the latch reloads it, so this is not an
/// update and the update proof rightly rejects it; the latch reload still has
/// to assign the variable the head reads, or every character is compared
/// against the first one.
#[test]
fn loop_head_reads_the_value_reloaded_at_the_latch() {
    fn unique_sized(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }
    let eax = reg(0x0, 4);
    let al = reg(0x0, 1);
    let rax = reg(0x0, 8);
    let rcx = reg(0x8, 8);
    let edx = reg(0x10, 4);
    let dl = reg(0x10, 1);
    let rdi = reg(0x38, 8);
    let zf = reg(0x206, 1);
    let blocks_spec = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rcx.clone()), vec![constant(0)]),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(0x70, 4)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    3,
                    PcodeOpcode::IntAdd,
                    Some(unique_sized(0x100, 8)),
                    vec![rdi.clone(), rcx.clone()],
                ),
                op(
                    4,
                    PcodeOpcode::Load,
                    Some(unique_sized(0x110, 1)),
                    vec![constant(3), unique_sized(0x100, 8)],
                ),
                op(
                    5,
                    PcodeOpcode::IntZExt,
                    Some(edx.clone()),
                    vec![unique_sized(0x110, 1)],
                ),
                op(
                    6,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![dl.clone(), Varnode::constant(0, 1)],
                ),
                op(
                    7,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1040), zf.clone()],
                ),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(8, PcodeOpcode::IntSExt, Some(edx.clone()), vec![dl.clone()]),
                op(9, PcodeOpcode::IntSExt, Some(eax.clone()), vec![al.clone()]),
                op(
                    10,
                    PcodeOpcode::IntSub,
                    Some(eax.clone()),
                    vec![eax.clone(), Varnode::constant(1, 4)],
                ),
                op(
                    11,
                    PcodeOpcode::IntNotEqual,
                    Some(zf.clone()),
                    vec![edx.clone(), eax.clone()],
                ),
                op(
                    12,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1050), zf.clone()],
                ),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![
                op(
                    13,
                    PcodeOpcode::IntAdd,
                    Some(rcx.clone()),
                    vec![rcx.clone(), constant(1)],
                ),
                op(
                    14,
                    PcodeOpcode::IntAdd,
                    Some(unique_sized(0x120, 8)),
                    vec![rcx.clone(), constant(0x1400_1800)],
                ),
                op(
                    15,
                    PcodeOpcode::Load,
                    Some(unique_sized(0x130, 1)),
                    vec![constant(3), unique_sized(0x120, 8)],
                ),
                op(
                    16,
                    PcodeOpcode::IntZExt,
                    Some(eax.clone()),
                    vec![unique_sized(0x130, 1)],
                ),
                op(
                    17,
                    PcodeOpcode::IntZExt,
                    Some(rax.clone()),
                    vec![eax.clone()],
                ),
                op(
                    18,
                    PcodeOpcode::IntNotEqual,
                    Some(zf.clone()),
                    vec![al.clone(), Varnode::constant(0, 1)],
                ),
                op(
                    19,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1010), zf.clone()],
                ),
            ],
        ),
        block_at(
            0x1040,
            4,
            vec![
                op(
                    20,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(1, 4)],
                ),
                op(21, PcodeOpcode::Return, None, vec![eax.clone()]),
            ],
        ),
        block_at(
            0x1050,
            5,
            vec![
                op(
                    22,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op(23, PcodeOpcode::Return, None, vec![eax.clone()]),
            ],
        ),
    ];
    let mut blocks = blocks_spec;
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![4, 2];
    blocks[2].successors = vec![5, 3];
    blocks[3].successors = vec![1, 4];
    let pcode = pcode_function(blocks);
    let options = test_options();

    let code = crate::midend::orchestrate::builder_names::render_mlil_preview(
        &pcode, "check", 0x1000, &options,
    )
    .expect("render latch reload loop");

    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let seed = lines
        .iter()
        .find_map(|line| line.strip_suffix(" = 112;"))
        .unwrap_or_else(|| panic!("the preheader seed should be a named variable:\n{code}"));
    assert!(
        lines
            .iter()
            .any(|line| line.contains(seed) && line.contains("- 1")),
        "the head must compare against the seeded variable:\n{code}"
    );
    let assignments = lines
        .iter()
        .filter(|line| line.starts_with(&format!("{seed} = ")))
        .count();
    assert!(
        assignments >= 2,
        "the latch reload must assign `{seed}`, the variable the head reads, \
         not a name nothing reads:\n{code}"
    );
}

#[test]
fn loop_carried_update_after_guarded_entry_write_uses_parameter() {
    // Entry block conditionally zeroes the parameter register inside a
    // same-block-forward predication body (ARM `movlt r0,#0`), then falls into
    // a loop that advances it (`ldr ..., [r0], #4`). The carried value must
    // bind to param_1, not an uninitialized temp created from the guarded write.
    let ecx = reg(0x08, 4);
    let cond = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x10,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntSLess,
                    Some(cond.clone()),
                    vec![ecx.clone(), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1003), cond.clone()],
                ),
                op(2, PcodeOpcode::Copy, Some(ecx.clone()), vec![constant(0)]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    4,
                    PcodeOpcode::IntAdd,
                    Some(ecx.clone()),
                    vec![ecx.clone(), constant(4)],
                ),
                op(5, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        ),
        block_at(0x1020, 2, vec![op(6, PcodeOpcode::Return, None, vec![])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let _ = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    assert!(
        loop_body
            .iter()
            .any(|stmt| lhs_var(stmt) == Some("param_1")),
        "guarded entry write must not turn the loop carrier into an uninitialized temp: {loop_body:?}"
    );
}

/// `prove_loop_carried_register_update` as it was before a block's reads and
/// kills of a key were kept per block: every block a walk reaches has all its
/// ops tested, and membership in the loop body is asked of the body's list.
fn loop_carried_proof_by_op_walk(
    builder: &PreviewBuilder<'_>,
    block_idx: usize,
    op_idx: usize,
    output: &Varnode,
) -> Option<(usize, (usize, usize))> {
    use std::collections::VecDeque;

    let key = VarnodeKey::from(output);
    let blocks = &builder.pcode.blocks;
    if blocks
        .get(block_idx)
        .is_some_and(|block| builder.op_is_inside_same_block_forward_cmov_body(block, op_idx))
    {
        return None;
    }
    let kills = |block: &crate::pcode::PcodeBasicBlock, idx: usize| {
        !builder.op_is_inside_same_block_forward_cmov_body(block, idx)
            && PreviewBuilder::op_kills_varnode_definition(&block.ops[idx], &key)
    };
    let successors = |idx: usize| builder.successors.get(idx).into_iter().flatten().copied();
    let entry_value_reaches_definition = |body: &[usize], head: usize| {
        let mut queue = VecDeque::from([(head, false)]);
        let mut visited = HashSet::default();
        while let Some((idx, mut observed_read)) = queue.pop_front() {
            if !body.contains(&idx) || !visited.insert((idx, observed_read)) {
                continue;
            }
            let Some(block) = blocks.get(idx) else {
                continue;
            };
            let mut killed = false;
            for (candidate_idx, candidate) in block.ops.iter().enumerate() {
                if idx == block_idx && candidate_idx == op_idx {
                    return observed_read || PreviewBuilder::op_reads_varnode_key(candidate, &key);
                }
                if builder.op_is_inside_same_block_forward_cmov_body(block, candidate_idx) {
                    continue;
                }
                observed_read |= PreviewBuilder::op_reads_varnode_key(candidate, &key);
                if PreviewBuilder::op_kills_varnode_definition(candidate, &key) {
                    killed = true;
                    break;
                }
            }
            if !killed {
                queue.extend(
                    successors(idx)
                        .filter(|successor| *successor != head)
                        .map(|successor| (successor, observed_read)),
                );
            }
        }
        false
    };
    let definition_reaches_backedge = |body: &[usize], head: usize| {
        let Some(definition_block) = blocks.get(block_idx) else {
            return false;
        };
        if (op_idx + 1..definition_block.ops.len()).any(|idx| kills(definition_block, idx)) {
            return false;
        }
        let mut queue: VecDeque<usize> = successors(block_idx).collect();
        let mut visited = HashSet::default();
        while let Some(idx) = queue.pop_front() {
            if idx == head {
                return true;
            }
            if !body.contains(&idx) || !visited.insert(idx) {
                continue;
            }
            let Some(block) = blocks.get(idx) else {
                continue;
            };
            if (0..block.ops.len()).any(|candidate_idx| kills(block, candidate_idx)) {
                continue;
            }
            queue.extend(successors(idx));
        }
        false
    };
    builder
        .loop_bodies
        .iter()
        .filter(|loop_body| loop_body.body.contains(&block_idx))
        .filter(|loop_body| {
            entry_value_reaches_definition(&loop_body.body, loop_body.head)
                && definition_reaches_backedge(&loop_body.body, loop_body.head)
        })
        .min_by_key(|loop_body| loop_body.body.len())
        .map(|loop_body| (loop_body.head, (block_idx, op_idx)))
}

#[test]
fn loop_carried_proofs_from_block_scans_are_the_proofs_of_the_op_walks() {
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) as usize) % bound
        }
    }
    // Two registers, the low half of the first, and a temporary.
    let storages = [reg(0x0, 8), reg(0x0, 4), reg(0x8, 8), varnode(0x40)];
    let options = test_options();
    let (mut proofs, mut refusals, mut guarded_kills, mut loops) = (0, 0, 0, 0);
    for seed in 0..160 {
        let mut rng = Rng(seed);
        let block_count = 2 + rng.below(7);
        let mut seq = 0u32;
        let mut blocks = Vec::new();
        for block_idx in 0..block_count {
            let mut ops = Vec::new();
            for _ in 0..rng.below(6) {
                let a = storages[rng.below(storages.len())].clone();
                let b = storages[rng.below(storages.len())].clone();
                match rng.below(8) {
                    // A self-update, the shape the proof is about.
                    0..=2 => ops.push(op(
                        seq,
                        PcodeOpcode::IntAdd,
                        Some(a.clone()),
                        vec![a, constant(1)],
                    )),
                    3 => ops.push(op(seq, PcodeOpcode::IntAdd, Some(a), vec![b, constant(2)])),
                    4 => ops.push(op(seq, PcodeOpcode::Copy, Some(a), vec![constant(7)])),
                    // A widening that keeps the value it reads.
                    5 => ops.push(op(
                        seq,
                        PcodeOpcode::IntZExt,
                        Some(reg(0x0, 8)),
                        vec![reg(0x0, 4)],
                    )),
                    6 => ops.push(op(seq, PcodeOpcode::Copy, Some(varnode(0x80)), vec![a])),
                    // A guarded write: the branch skips the one op after it.
                    _ => {
                        ops.push(op(
                            seq,
                            PcodeOpcode::CBranch,
                            None,
                            vec![constant(2), varnode(0x90)],
                        ));
                        seq += 1;
                        ops.push(op(seq, PcodeOpcode::Copy, Some(a), vec![b]));
                        seq += 1;
                        ops.push(op(
                            seq,
                            PcodeOpcode::Copy,
                            Some(varnode(0x98)),
                            vec![constant(0)],
                        ));
                    }
                }
                seq += 1;
            }
            // The terminator is where the edges come from: a conditional
            // branch to any block (often a back edge) next to the fall
            // through, or the fall through alone.
            let start = |idx: usize| 0x10_0000 + 0x100 * idx as i64;
            if rng.below(2) == 0 {
                let target = rng.below(block_count);
                ops.push(op(
                    seq,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(start(target)), varnode(0x90)],
                ));
            } else if block_idx + 1 < block_count {
                ops.push(op(
                    seq,
                    PcodeOpcode::Branch,
                    None,
                    vec![constant(start(block_idx + 1))],
                ));
            } else {
                ops.push(op(seq, PcodeOpcode::Return, None, vec![]));
            }
            seq += 1;
            blocks.push(block_at(start(block_idx) as u64, block_idx as u32, ops));
        }
        let pcode = pcode_function(blocks);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        loops += builder.loop_bodies.len();
        for (block_idx, block) in pcode.blocks.iter().enumerate() {
            let spans = builder.same_block_forward_cmov_spans(block);
            for (op_idx, candidate) in block.ops.iter().enumerate() {
                let Some(output) = candidate.output.as_ref() else {
                    continue;
                };
                guarded_kills += usize::from(
                    spans
                        .iter()
                        .any(|&(branch, target)| branch < op_idx && op_idx < target),
                );
                let expected = loop_carried_proof_by_op_walk(&builder, block_idx, op_idx, output);
                let proof = builder
                    .prove_loop_carried_register_update(block_idx, op_idx, output)
                    .map(|proof| (proof.loop_head(), proof.definition_site()));
                assert_eq!(
                    proof, expected,
                    "seed {seed}: block {block_idx} op {op_idx} writing {output:?}\n{pcode:#?}"
                );
                // A fork answers from the scans its origin kept.
                assert_eq!(
                    builder
                        .clone()
                        .prove_loop_carried_register_update(block_idx, op_idx, output)
                        .map(|proof| (proof.loop_head(), proof.definition_site())),
                    expected
                );
                if expected.is_some() {
                    proofs += 1;
                } else {
                    refusals += 1;
                }
            }
        }
    }
    assert!(
        proofs > 100 && refusals > 100 && guarded_kills > 100 && loops > 100,
        "the generated functions must hold every case: {proofs} proofs, {refusals} refusals, \
         {guarded_kills} guarded writes, {loops} loops"
    );
}

#[test]
fn a_block_scan_is_kept_per_block_and_key_and_shared_with_forks() {
    let (rax, rdx) = (reg(0x0, 8), reg(0x8, 8));
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(varnode(0x40)), vec![rax.clone()]),
                op(1, PcodeOpcode::Copy, Some(rdx.clone()), vec![constant(3)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0)]),
            ],
        ),
        block_at(
            0x1100,
            1,
            vec![op(3, PcodeOpcode::Branch, None, vec![constant(0)])],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let (rax_key, rdx_key) = (VarnodeKey::from(&rax), VarnodeKey::from(&rdx));

    let scan = |read, killed| Some(BlockKeyScan { read, killed });
    assert_eq!(builder.block_key_scan(0, &rax_key), scan(true, false));
    assert_eq!(builder.block_key_scan(0, &rdx_key), scan(false, true));
    assert_eq!(builder.block_key_scan(1, &rax_key), scan(false, false));
    assert_eq!(builder.block_key_scan(2, &rax_key), None, "no such block");
    assert_eq!(builder.block_key_scans.borrow().len(), 3);

    // A known block and key is read back, also by a fork: a scan planted for
    // it is the one returned.
    let fork = builder.clone();
    assert_eq!(
        builder.block_key_scans.borrow_mut().insert(
            (0, rax_key.clone()),
            BlockKeyScan {
                read: false,
                killed: true
            }
        ),
        scan(true, false)
    );
    assert_eq!(fork.block_key_scan(0, &rax_key), scan(false, true));
}

/// `loop_head_phi_latch_binding_name` asks `definition_is_carried_to_a_loop_head`
/// before it runs the naming loop. A definition that question refuses must be
/// one the loop gives no name and leaves the builder as it found it.
#[test]
fn a_definition_carried_to_no_loop_head_is_one_the_latch_naming_skips() {
    let options = MlilPreviewOptions::default();
    let (mut carried, mut named, mut skipped) = (0, 0, 0);
    for seed in 0..300u64 {
        let pcode = crate::midend::builder::ssa_test_support::random_function(seed);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        for (site, pieces) in &ssa.operation_outputs {
            let block_idx = site.block as usize;
            let mut fork = builder.clone();
            let name = fork.loop_head_phi_latch_binding_name_of(block_idx, pieces);
            if builder.definition_is_carried_to_a_loop_head(block_idx, pieces) {
                carried += 1;
                named += usize::from(name.is_some());
                continue;
            }
            skipped += 1;
            assert_eq!(name, None, "seed {seed}, definition {site:?}");
            assert_eq!(
                (
                    &fork.temps,
                    &fork.params,
                    &*fork.materialized_vns,
                    &fork.explicit_merge_bindings
                ),
                (
                    &builder.temps,
                    &builder.params,
                    &*builder.materialized_vns,
                    &builder.explicit_merge_bindings
                ),
                "seed {seed}, definition {site:?}: the naming loop changed the builder"
            );
        }
    }
    assert!(
        carried > 100 && named > 0 && skipped > 1000,
        "the generated functions must hold every case: {carried} carried ({named} named), \
         {skipped} skipped"
    );
}

/// `loop_head_phi_latch_binding_name_of` as it was when it copied every loop
/// body around the definition and every phi of its head, and split each
/// phi's operands by walking the body's block list.
fn latch_binding_name_by_copies(
    builder: &mut PreviewBuilder,
    block_idx: usize,
    pieces: &[fission_midend_core::ir::SsaAccessPiece],
    looked_at: &mut usize,
) -> Option<String> {
    let mut chosen: Option<String> = None;
    let loop_bodies = builder
        .loop_bodies
        .iter()
        .filter(|loop_body| loop_body.body.contains(&block_idx))
        .cloned()
        .collect::<Vec<_>>();
    for loop_body in loop_bodies {
        let Some(phis) = builder
            .scalar_ssa
            .phis
            .get(&(loop_body.head as u32))
            .cloned()
        else {
            continue;
        };
        for phi in phis {
            let (latch, entry): (Vec<&fission_midend_core::ir::SsaPhiOperand>, Vec<_>) = phi
                .operands
                .iter()
                .partition(|operand| loop_body.body.contains(&(operand.predecessor as usize)));
            let carried_by_this_definition = latch
                .iter()
                .any(|operand| pieces.iter().any(|piece| piece.value == operand.value));
            if entry.is_empty() || !carried_by_this_definition {
                continue;
            }
            let storage_varnode = Varnode {
                space_id: phi.storage.space_id,
                offset: phi.storage.offset,
                size: phi.storage.size,
                is_constant: false,
                constant_val: 0,
            };
            let head_key = VarnodeKey::from(&storage_varnode);
            if !builder.loop_phi_output_read_before_redefinition(&loop_body, &head_key) {
                continue;
            }
            *looked_at += 1;
            let mut names = BTreeSet::new();
            for operand in entry {
                let value = builder.scalar_ssa.value(operand.value)?;
                let fission_midend_core::ir::SsaValueDefinition::Operation(definition) =
                    value.definition
                else {
                    return None;
                };
                let definition_op = builder
                    .pcode
                    .blocks
                    .get(definition.block as usize)?
                    .ops
                    .get(definition.op as usize)?
                    .clone();
                let definition_output = definition_op.output.as_ref()?.clone();
                let name = builder.loop_phi_entry_binding_name(
                    definition,
                    &definition_op,
                    &definition_output,
                )?;
                names.insert(name.clone());
            }
            let mut names = names.into_iter();
            let (Some(name), None) = (names.next(), names.next()) else {
                return None;
            };
            if !PreviewBuilder::is_threadable_scalar_temp_name(&name) {
                return None;
            }
            if chosen.as_ref().is_some_and(|previous| *previous != name) {
                return None;
            }
            chosen = Some(name);
        }
    }
    chosen.filter(|name| builder.temps.get(name.as_str()).is_some())
}

/// Finding the phis first and naming from them after gives the name, and
/// leaves the builder, as naming phi by phi over copies did.
#[test]
fn the_latch_name_found_without_copies_is_the_one_found_with_them() {
    let options = MlilPreviewOptions::default();
    let (mut named, mut unnamed, mut looked_at, mut several, mut changed) = (0, 0, 0, 0, 0);
    let mut outside_its_loops = 0;
    // Definitions with several loop-head phis are rare among these functions:
    // the floor on them needs this many seeds.
    for seed in 0..6000u64 {
        let pcode = crate::midend::builder::ssa_test_support::random_function(seed);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        for (site, pieces) in &ssa.operation_outputs {
            let block_idx = site.block as usize;
            let (mut with_copies, mut without) = (builder.clone(), builder.clone());
            let mut phis = 0;
            let expected =
                latch_binding_name_by_copies(&mut with_copies, block_idx, pieces, &mut phis);
            let name = without.loop_head_phi_latch_binding_name_of(block_idx, pieces);
            assert_eq!(name, expected, "seed {seed}, definition {site:?}");
            assert_eq!(
                (
                    &without.temps,
                    &without.params,
                    &*without.materialized_vns,
                    &without.explicit_merge_bindings
                ),
                (
                    &with_copies.temps,
                    &with_copies.params,
                    &*with_copies.materialized_vns,
                    &with_copies.explicit_merge_bindings
                ),
                "seed {seed}, definition {site:?}: the builders differ after naming"
            );
            assert_eq!(
                builder.definition_is_carried_to_a_loop_head(block_idx, pieces),
                carried_to_a_loop_head_by_lists(&builder, block_idx, pieces),
                "seed {seed}, definition {site:?}"
            );
            looked_at += phis;
            several += usize::from(phis > 1);
            if phis == 0 {
                continue;
            }
            named += usize::from(name.is_some());
            unnamed += usize::from(name.is_none());
            changed += usize::from(
                without.temps != builder.temps
                    || without.explicit_merge_bindings != builder.explicit_merge_bindings,
            );
            // The same pieces asked about as if another block wrote them: a
            // loop that does not hold that block is not looked at, whatever
            // its phis carry.
            for elsewhere in (0..pcode.blocks.len()).filter(|other| *other != block_idx) {
                let (mut with_copies, mut without) = (builder.clone(), builder.clone());
                let mut phis_elsewhere = 0;
                let expected = latch_binding_name_by_copies(
                    &mut with_copies,
                    elsewhere,
                    pieces,
                    &mut phis_elsewhere,
                );
                assert_eq!(
                    without.loop_head_phi_latch_binding_name_of(elsewhere, pieces),
                    expected,
                    "seed {seed}, definition {site:?} asked about from block {elsewhere}"
                );
                assert_eq!(
                    (&without.temps, &without.explicit_merge_bindings),
                    (&with_copies.temps, &with_copies.explicit_merge_bindings),
                    "seed {seed}, definition {site:?} asked about from block {elsewhere}"
                );
                assert_eq!(
                    builder.definition_is_carried_to_a_loop_head(elsewhere, pieces),
                    carried_to_a_loop_head_by_lists(&builder, elsewhere, pieces),
                    "seed {seed}, definition {site:?} asked about from block {elsewhere}"
                );
                outside_its_loops += usize::from(phis_elsewhere < phis);
            }
        }
    }
    assert!(
        named > 80
            && unnamed > 450
            && looked_at > 600
            && several > 30
            && changed > 170
            && outside_its_loops > 1000,
        "the generated functions must hold every case: {named} named, {unnamed} carried and \
         not named, {looked_at} phis named from ({several} definitions with several), \
         {changed} namings that changed the builder, {outside_its_loops} asked about from a \
         block outside a loop that carries them"
    );
}

/// `definition_is_carried_to_a_loop_head` as it was when it asked the body's
/// block list about every operand.
fn carried_to_a_loop_head_by_lists(
    builder: &PreviewBuilder,
    block_idx: usize,
    pieces: &[fission_midend_core::ir::SsaAccessPiece],
) -> bool {
    builder.loop_bodies.iter().any(|loop_body| {
        loop_body.body.contains(&block_idx)
            && builder
                .scalar_ssa
                .phis
                .get(&(loop_body.head as u32))
                .is_some_and(|phis| {
                    phis.iter().any(|phi| {
                        let in_body = |operand: &fission_midend_core::ir::SsaPhiOperand| {
                            loop_body.body.contains(&(operand.predecessor as usize))
                        };
                        phi.operands.iter().any(|operand| {
                            pieces.iter().any(|piece| piece.value == operand.value)
                                && in_body(operand)
                        }) && phi.operands.iter().any(|operand| !in_body(operand))
                    })
                })
    })
}

/// `r0 = 0; do { r0 += r1; if (r0 & 1) r0 ^= 3; } while (--r2); return r0;`,
/// the guarded write a predicated instruction (`add r0, r0, r1; tst r0, #1;
/// eorne r0, r0, #3`).
fn accumulator_with_guarded_write() -> PcodeFunction {
    let r0 = reg(0x20, 4);
    let r1 = reg(0x24, 4);
    let r2 = reg(0x28, 4);
    let flag = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let cond_zero = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x110,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let skip_target = Varnode {
        space_id: 3,
        offset: 0x1010,
        size: 4,
        is_constant: true,
        constant_val: 0x1010,
    };
    let loop_target = Varnode {
        space_id: 3,
        offset: 0x1004,
        size: 4,
        is_constant: true,
        constant_val: 0x1004,
    };
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(r0.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![loop_target.clone()]),
            ],
        ),
        block_at(
            0x1004,
            1,
            vec![
                PcodeOp {
                    address: 0x1004,
                    ..op(
                        3,
                        PcodeOpcode::IntAdd,
                        Some(r0.clone()),
                        vec![r0.clone(), r1.clone()],
                    )
                },
                PcodeOp {
                    address: 0x1008,
                    ..op(
                        4,
                        PcodeOpcode::IntAnd,
                        Some(flag.clone()),
                        vec![r0.clone(), Varnode::constant(1, 4)],
                    )
                },
                PcodeOp {
                    address: 0x1008,
                    ..op(
                        5,
                        PcodeOpcode::IntEqual,
                        Some(cond_zero.clone()),
                        vec![flag.clone(), Varnode::constant(0, 1)],
                    )
                },
                // Same-block forward skip guarding the predicated xor on r0.
                PcodeOp {
                    address: 0x100c,
                    ..op(
                        6,
                        PcodeOpcode::CBranch,
                        None,
                        vec![skip_target.clone(), cond_zero.clone()],
                    )
                },
                PcodeOp {
                    address: 0x100c,
                    ..op(
                        7,
                        PcodeOpcode::IntXor,
                        Some(r0.clone()),
                        vec![r0.clone(), Varnode::constant(3, 4)],
                    )
                },
                PcodeOp {
                    address: 0x1010,
                    ..op(
                        8,
                        PcodeOpcode::IntSub,
                        Some(r2.clone()),
                        vec![r2.clone(), Varnode::constant(1, 4)],
                    )
                },
                PcodeOp {
                    address: 0x1014,
                    ..op(9, PcodeOpcode::CBranch, None, vec![loop_target, r2.clone()])
                },
            ],
        ),
        block_at(0x1018, 2, vec![op(10, PcodeOpcode::Return, None, vec![r0])]),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    pcode_function(blocks)
}

fn arm_options() -> MlilPreviewOptions {
    let mut options = test_options();
    options.calling_convention = CallingConvention::Arm32;
    options.pointer_size = 4;
    options.is_64bit = false;
    options.format = "ELF".to_string();
    options.pe_x64_only = false;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options
}

/// Lowers the block ahead of the loop and returns the variable it seeds.
fn lower_seed(builder: &mut PreviewBuilder<'_>, pcode: &PcodeFunction) -> String {
    let preheader = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("preheader lowering");
    preheader
        .iter()
        .find_map(lhs_var)
        .unwrap_or_else(|| panic!("expected preheader seed binding, got {preheader:?}"))
        .to_string()
}

/// The update of a loop-carried accumulator ahead of a same-block predicated
/// write keeps the variable its seed was given.
///
/// The guarded write keeps the register out of scalar SSA emission, so the
/// seed and the loop-carried add are distinct interfering high variables on
/// the same storage; the cover check must not count the claims of values that
/// stay in the loop's own variable.
#[test]
fn loop_carried_update_reuses_seed_before_same_block_guarded_write() {
    let pcode = accumulator_with_guarded_write();
    let options = arm_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let seed_name = lower_seed(&mut builder, &pcode);
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");

    let add_stmt = loop_body.iter().find(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    ..
                },
                ..
            }
        )
    });
    assert!(
        matches!(
            add_stmt,
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: add_lhs,
                    ..
                },
                ..
            }) if *lhs == seed_name && expr_var(add_lhs) == Some(seed_name.as_str())
        ),
        "loop-carried add should reuse seed {seed_name:?} on both lhs and accumulator input: {loop_body:?}"
    );
}

/// The values of a register take one variable only if every one already named
/// has it. A read lowered ahead of the writes that reach it is printed under
/// the register's own name, and no later write can change that.
#[test]
fn a_register_web_already_read_under_another_name_is_not_kept_in_one_variable() {
    let pcode = accumulator_with_guarded_write();
    let options = arm_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let seed_name = lower_seed(&mut builder, &pcode);
    let r0 = reg(0x20, 4);
    let can_be_kept = |builder: &PreviewBuilder<'_>, name: &str| {
        builder.register_web_can_be_kept_in(1, 0, &r0, name)
    };
    assert!(can_be_kept(&builder, &seed_name));
    assert!(
        !can_be_kept(&builder, "other"),
        "the seed is in `{seed_name}`"
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });
    builder.note_merged_register_read(&r0, &PreHirExpr::Var(seed_name.clone()));
    assert!(can_be_kept(&builder, &seed_name));
    builder.note_merged_register_read(&r0, &PreHirExpr::Var("other".to_string()));
    assert!(
        !can_be_kept(&builder, &seed_name),
        "the loop reads the value as `other`"
    );
}

/// `r2 = r0; do { if (r2 < 256) r2 ^= r3; if (r2 & 1) r2 = r12; } while (--r1);
/// return r2;`, both writes in the loop predicated instructions.
fn loop_variable_with_two_guarded_writes() -> PcodeFunction {
    let [r0, r1, r2, r3] = [0x20, 0x24, 0x28, 0x2c].map(|offset| reg(offset, 4));
    let unique = |offset: u64, size: u32| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let target = |address: u64| Varnode {
        space_id: 3,
        offset: address,
        size: 4,
        is_constant: true,
        constant_val: address as i64,
    };
    let at = |address: u64, op: PcodeOp| PcodeOp { address, ..op };
    let (above, bit, clear) = (unique(0x100, 1), unique(0x110, 4), unique(0x120, 1));
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(r2.clone()), vec![r0.clone()]),
                op(2, PcodeOpcode::Branch, None, vec![target(0x1004)]),
            ],
        ),
        block_at(
            0x1004,
            1,
            vec![
                at(
                    0x1004,
                    op(
                        3,
                        PcodeOpcode::IntLessEqual,
                        Some(above.clone()),
                        vec![Varnode::constant(256, 4), r2.clone()],
                    ),
                ),
                at(
                    0x1008,
                    op(4, PcodeOpcode::CBranch, None, vec![target(0x100c), above]),
                ),
                at(
                    0x1008,
                    op(
                        5,
                        PcodeOpcode::IntXor,
                        Some(r2.clone()),
                        vec![r2.clone(), r3],
                    ),
                ),
                at(
                    0x100c,
                    op(
                        6,
                        PcodeOpcode::IntAnd,
                        Some(bit.clone()),
                        vec![r2.clone(), Varnode::constant(1, 4)],
                    ),
                ),
                at(
                    0x100c,
                    op(
                        7,
                        PcodeOpcode::IntEqual,
                        Some(clear.clone()),
                        vec![bit, Varnode::constant(0, 4)],
                    ),
                ),
                at(
                    0x1010,
                    op(8, PcodeOpcode::CBranch, None, vec![target(0x1014), clear]),
                ),
                at(
                    0x1010,
                    op(9, PcodeOpcode::Copy, Some(r2.clone()), vec![reg(0x50, 4)]),
                ),
                at(
                    0x1014,
                    op(
                        10,
                        PcodeOpcode::IntSub,
                        Some(r1.clone()),
                        vec![r1.clone(), Varnode::constant(1, 4)],
                    ),
                ),
                at(
                    0x1018,
                    op(11, PcodeOpcode::CBranch, None, vec![target(0x1004), r1]),
                ),
            ],
        ),
        block_at(
            0x101c,
            2,
            vec![
                op(12, PcodeOpcode::Copy, Some(r0.clone()), vec![r2]),
                op(13, PcodeOpcode::Return, None, vec![r0]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![1, 2];
    pcode_function(blocks)
}

/// A loop lowered before the block ahead of it reads its variable before any
/// write of it has a name. The guarded writes keep the name of those reads:
/// under another one, the next pass tests the value from before the write.
#[test]
fn a_guarded_write_takes_the_name_the_loop_variable_was_read_under() {
    let pcode = loop_variable_with_two_guarded_writes();
    let options = arm_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let loop_body = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("loop lowering");
    let head = builder
        .merged_register_read_name(1, &reg(0x28, 4))
        .expect("the loop reads its variable once, at the head");
    let guarded: Vec<_> = loop_body
        .iter()
        .filter_map(|stmt| match stmt {
            PreHirStmt::If { then_body, .. } => Some(then_body.iter().find_map(lhs_var)),
            _ => None,
        })
        .collect();
    assert_eq!(
        guarded,
        [Some(head.as_str()), Some(head.as_str())],
        "the loop reads `{head}`: {loop_body:?}"
    );
    assert_eq!(lower_seed(&mut builder, &pcode), head);
    assert!(
        builder.params.contains_key(&2),
        "`param_4` stays the fourth parameter: {:?}",
        builder.params
    );
}

/// A block after the loop can be lowered first and name a write of the loop
/// variable. The name the loop reads its variable under then holds only some
/// of the writes, and giving it to one more splits the variable further.
#[test]
fn the_name_a_loop_variable_was_read_under_is_not_given_once_a_write_has_another() {
    let pcode = loop_variable_with_two_guarded_writes();
    let options = arm_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let r2 = reg(0x28, 4);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });
    builder.note_merged_register_read(&r2, &PreHirExpr::Var("r2".to_string()));
    assert_eq!(
        builder.merged_register_read_name(1, &r2).as_deref(),
        Some("r2")
    );
    let last_write = pcode.blocks[1]
        .ops
        .iter()
        .rfind(|op| op.output.as_ref() == Some(&r2))
        .expect("the loop writes its variable");
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&r2, last_write),
        "other".to_string(),
    );
    assert_eq!(
        builder.merged_register_read_name(1, &r2),
        None,
        "the last write of a pass is in `other`"
    );
}

/// Once the values of a register are kept in one variable, a merge of them and
/// a read of the merge use that variable too, not a name of their own.
#[test]
fn a_merge_of_a_register_web_kept_in_one_variable_is_that_variable() {
    let pcode = accumulator_with_guarded_write();
    let options = arm_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let seed_name = lower_seed(&mut builder, &pcode);
    let r0 = reg(0x20, 4);
    builder.keep_register_web_in(1, 0, &r0, &seed_name);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });
    let read = builder
        .lower_varnode(&r0, &mut HashSet::default())
        .expect("reads the loop value");
    assert_eq!(expr_var(&read), Some(seed_name.as_str()));
    let merge = builder.ensure_explicit_merge_binding_for_block(1, &r0);
    assert_eq!(merge.name, seed_name);
}
