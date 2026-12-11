//! Tests for common-subexpression elimination, including instruction-local branches.
use super::*;

fn run_cse(ops: Vec<PcodeOp>) -> Vec<PcodeOp> {
    let mut func = PcodeFunction {
        blocks: vec![crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    };
    CommonSubexpressionEliminator::new().eliminate(&mut func);
    func.blocks.remove(0).ops
}

#[test]
fn cse_keeps_zero_extensions_of_different_widths_apart() {
    // y:4 = ZEXT(x:1); z:8 = ZEXT(x:1). Rewriting z into COPY y hands back a
    // 4-byte value where an 8-byte one was asked for.
    let x = cse_vn(0x10, 1);
    let ops = run_cse(vec![
        cse_op(0, PcodeOpcode::IntZExt, cse_vn(0x100, 4), vec![x.clone()]),
        cse_op(1, PcodeOpcode::IntZExt, cse_vn(0x108, 8), vec![x]),
    ]);
    assert_eq!(ops[1].opcode, PcodeOpcode::IntZExt);
}

#[test]
fn cse_forgets_an_expression_once_an_input_is_overwritten() {
    // t = a + b; a = c; u = a + b  -- the second `a + b` is a different value.
    let (a, b, c) = (cse_vn(0x10, 4), cse_vn(0x20, 4), cse_vn(0x30, 4));
    let ops = run_cse(vec![
        cse_op(
            0,
            PcodeOpcode::IntAdd,
            cse_vn(0x100, 4),
            vec![a.clone(), b.clone()],
        ),
        cse_op(1, PcodeOpcode::Copy, a.clone(), vec![c]),
        cse_op(2, PcodeOpcode::IntAdd, cse_vn(0x104, 4), vec![a, b]),
    ]);
    assert_eq!(ops[2].opcode, PcodeOpcode::IntAdd);
}

#[test]
fn cse_forgets_an_expression_once_its_result_is_overwritten() {
    // x = a + b; x = c; y = a + b  -- `x` no longer holds `a + b`.
    let (a, b, c, x) = (
        cse_vn(0x10, 4),
        cse_vn(0x20, 4),
        cse_vn(0x30, 4),
        cse_vn(0x100, 4),
    );
    let ops = run_cse(vec![
        cse_op(
            0,
            PcodeOpcode::IntAdd,
            x.clone(),
            vec![a.clone(), b.clone()],
        ),
        cse_op(1, PcodeOpcode::Copy, x, vec![c]),
        cse_op(2, PcodeOpcode::IntAdd, cse_vn(0x104, 4), vec![a, b]),
    ]);
    assert_eq!(ops[2].opcode, PcodeOpcode::IntAdd);
}

#[test]
fn cse_forgets_an_expression_when_a_sub_register_of_an_input_is_written() {
    // a is 4 bytes at 0x10; a write to the 2 bytes at 0x12 overlaps it.
    let (a, b) = (cse_vn(0x10, 4), cse_vn(0x20, 4));
    let ops = run_cse(vec![
        cse_op(
            0,
            PcodeOpcode::IntAdd,
            cse_vn(0x100, 4),
            vec![a.clone(), b.clone()],
        ),
        cse_op(1, PcodeOpcode::Copy, cse_vn(0x12, 2), vec![cse_vn(0x40, 2)]),
        cse_op(2, PcodeOpcode::IntAdd, cse_vn(0x104, 4), vec![a, b]),
    ]);
    assert_eq!(ops[2].opcode, PcodeOpcode::IntAdd);
}

#[test]
fn cse_does_not_cache_a_result_that_overwrote_its_own_input() {
    // a = a + b; c = a + b  -- the second `a` is the new one.
    let (a, b) = (cse_vn(0x10, 4), cse_vn(0x20, 4));
    let ops = run_cse(vec![
        cse_op(
            0,
            PcodeOpcode::IntAdd,
            a.clone(),
            vec![a.clone(), b.clone()],
        ),
        cse_op(1, PcodeOpcode::IntAdd, cse_vn(0x104, 4), vec![a, b]),
    ]);
    assert_eq!(ops[1].opcode, PcodeOpcode::IntAdd);
}

#[test]
fn cse_forgets_everything_across_a_call_or_store() {
    for barrier in [
        PcodeOpcode::Call,
        PcodeOpcode::CallOther,
        PcodeOpcode::Store,
    ] {
        let (a, b) = (cse_vn(0x10, 4), cse_vn(0x20, 4));
        let mut call = cse_op(1, barrier, cse_vn(0x500, 4), vec![cse_vn(0x50, 8)]);
        call.output = None;
        let ops = run_cse(vec![
            cse_op(
                0,
                PcodeOpcode::IntAdd,
                cse_vn(0x100, 4),
                vec![a.clone(), b.clone()],
            ),
            call,
            cse_op(2, PcodeOpcode::IntAdd, cse_vn(0x104, 4), vec![a, b]),
        ]);
        assert_eq!(ops[2].opcode, PcodeOpcode::IntAdd, "{barrier:?}");
    }
}

#[test]
fn cse_still_merges_a_repeat_with_unrelated_writes_in_between() {
    let (a, b) = (cse_vn(0x10, 4), cse_vn(0x20, 4));
    let ops = run_cse(vec![
        cse_op(
            0,
            PcodeOpcode::IntAdd,
            cse_vn(0x100, 4),
            vec![a.clone(), b.clone()],
        ),
        cse_op(
            1,
            PcodeOpcode::Copy,
            cse_vn(0x300, 4),
            vec![cse_vn(0x40, 4)],
        ),
        cse_op(2, PcodeOpcode::IntAdd, cse_vn(0x104, 4), vec![a, b]),
    ]);
    assert_eq!(ops[2].opcode, PcodeOpcode::Copy);
}

/// One p-code op of a single machine instruction at `LOCAL_INSN`: every op
/// shares the address and `seq` is its index in the block, which is how SLEIGH
/// numbers the ops an instruction-local branch jumps between.
const LOCAL_INSN: u64 = 0x1000;

fn local_op(seq: u32, opcode: PcodeOpcode, output: Varnode, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        address: LOCAL_INSN,
        ..cse_op(seq, opcode, output, inputs)
    }
}

/// `CBRANCH <delta ops away>, cond`: SLEIGH's p-code-relative encoding, a
/// signed op count in the constant space.
fn local_cbranch(seq: u32, delta: i64, cond: Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::CBranch,
        address: LOCAL_INSN,
        output: None,
        inputs: vec![Varnode::constant(delta, 4), cond],
        asm_mnemonic: None,
    }
}

fn local_return(seq: u32) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Return,
        address: LOCAL_INSN,
        output: None,
        inputs: vec![],
        asm_mnemonic: None,
    }
}

/// Where [`run_local_block`] records the code address a branch left the block
/// for, so two runs can be compared on the exit they took.
const LEFT_BLOCK_FOR: (u64, u64) = (u64::MAX, 0);

/// Execute one block on concrete 32-bit values and return every storage
/// location written, keyed by `(space, offset)`.
///
/// This is the oracle for the instruction-local-branch tests. It resolves
/// branch targets itself and shares nothing with `block_cfg` or the CSE pass:
/// a relative target is `index + delta` (`seq` is the op index), a code
/// address is the first op at that address, and one with no op in the block
/// ends the run. Varnodes in these tests never partially overlap, so a
/// location is a whole value. `None` means the step budget ran out, which
/// proves nothing.
fn run_local_block(
    ops: &[PcodeOp],
    initial: &[(Varnode, u32)],
) -> Option<std::collections::BTreeMap<(u64, u64), u32>> {
    fn read(state: &std::collections::BTreeMap<(u64, u64), u32>, vn: &Varnode) -> u32 {
        if vn.is_constant {
            vn.constant_val as u32
        } else {
            state.get(&(vn.space_id, vn.offset)).copied().unwrap_or(0)
        }
    }

    let mut state: std::collections::BTreeMap<(u64, u64), u32> = initial
        .iter()
        .map(|(vn, value)| ((vn.space_id, vn.offset), *value))
        .collect();
    let mut pc = 0usize;
    for _ in 0..10_000 {
        let Some(op) = ops.get(pc) else {
            return Some(state);
        };
        assert_eq!(op.seq_num as usize, pc, "seq must be the op index");
        let binary =
            |f: fn(u32, u32) -> u32| f(read(&state, &op.inputs[0]), read(&state, &op.inputs[1]));
        let value = match op.opcode {
            PcodeOpcode::Return => return Some(state),
            PcodeOpcode::CBranch => {
                let target = &op.inputs[0];
                if read(&state, &op.inputs[1]) == 0 {
                    pc += 1;
                } else if target.is_constant {
                    pc = usize::try_from(pc as i64 + target.constant_val)
                        .expect("branch target inside the block");
                } else if let Some(idx) = ops.iter().position(|o| o.address == target.offset) {
                    pc = idx;
                } else {
                    state.insert(LEFT_BLOCK_FOR, target.offset as u32);
                    return Some(state);
                }
                continue;
            }
            PcodeOpcode::Copy => read(&state, &op.inputs[0]),
            PcodeOpcode::BoolNegate => u32::from(read(&state, &op.inputs[0]) == 0),
            PcodeOpcode::IntAdd => binary(u32::wrapping_add),
            PcodeOpcode::IntSub => binary(u32::wrapping_sub),
            PcodeOpcode::IntXor => binary(|a, b| a ^ b),
            PcodeOpcode::IntEqual => binary(|a, b| u32::from(a == b)),
            PcodeOpcode::IntNotEqual => binary(|a, b| u32::from(a != b)),
            PcodeOpcode::IntLessEqual => binary(|a, b| u32::from(a <= b)),
            other => panic!("the test interpreter does not model {other:?}"),
        };
        let out = op.output.as_ref().expect("value op has an output");
        state.insert((out.space_id, out.offset), value);
        pc += 1;
    }
    None
}

/// Assert that CSE left the block's behaviour alone for every listed input,
/// and hand back the rewritten ops for shape assertions.
fn assert_cse_preserves_local_block(
    ops: Vec<PcodeOp>,
    inputs: &[Vec<(Varnode, u32)>],
) -> Vec<PcodeOp> {
    let optimized = run_cse(ops.clone());
    for initial in inputs {
        let expected = run_local_block(&ops, initial).expect("original block terminates");
        let actual = run_local_block(&optimized, initial).expect("rewritten block terminates");
        assert_eq!(
            actual, expected,
            "CSE changed the block's result for inputs {initial:?}\nbefore: {ops:#?}\nafter: {optimized:#?}"
        );
    }
    optimized
}

#[test]
fn cse_does_not_reuse_an_expression_an_instruction_local_branch_may_skip() {
    // 0: CBRANCH +2, c          ; skips op 1 when c != 0
    // 1: t0 = a + b
    // 2: t1 = a + b             ; t0 is stale here whenever op 1 was skipped
    // 3: RETURN
    let (a, b, c) = (cse_vn(0x10, 4), cse_vn(0x20, 4), cse_vn(0x30, 4));
    let (t0, t1) = (cse_vn(0x100, 4), cse_vn(0x108, 4));
    let ops = vec![
        local_cbranch(0, 2, c.clone()),
        local_op(
            1,
            PcodeOpcode::IntAdd,
            t0.clone(),
            vec![a.clone(), b.clone()],
        ),
        local_op(2, PcodeOpcode::IntAdd, t1, vec![a.clone(), b.clone()]),
        local_return(3),
    ];
    let inputs: Vec<Vec<(Varnode, u32)>> = [0u32, 1]
        .into_iter()
        .map(|taken| {
            vec![
                (a.clone(), 7),
                (b.clone(), 5),
                (c.clone(), taken),
                (t0.clone(), 0xdead_beef),
            ]
        })
        .collect();
    let optimized = assert_cse_preserves_local_block(ops, &inputs);
    assert_eq!(optimized[2].opcode, PcodeOpcode::IntAdd);
}

#[test]
fn cse_does_not_reuse_a_flag_test_a_conditional_instruction_may_skip() {
    // P-code lifted from a real binary, where the old pass made this rewrite:
    // `memmem` in glibc 2.39 for ARMv7 Thumb-2 (Ubuntu libc6-armhf-cross
    // 2.39-0ubuntu8cross1, libc.so.6 at 0x6dbba), as the optimizer sees it
    // after its earlier passes, less the N and V flag ops.
    //
    //   6dbba: cmp   r6, r2
    //   6dbbc: it    lo
    //   6dbbe: movlo r1, #0
    //   6dbc0: cbz   r1, 0x6dbdc
    //
    // Every ARM data-processing instruction leaves `result == 0` in the
    // scratch flag `tmpZR`, so the conditional move computes `r1 == 0` into
    // it, and `cbz` then asks for `r1 == 0` again. When the move is skipped
    // `tmpZR` still holds the `cmp`'s `r6 == r2`. This is the code-address
    // encoding of the skip: the branch names the next instruction, which sits
    // in the same block.
    let vn = |space_id: u64, offset: u64, size: u32| Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let (r1, r2, r6) = (vn(4, 0x24, 4), vn(4, 0x28, 4), vn(4, 0x38, 4));
    let (zr, cy, tmp_zr, tmp_cy) = (
        vn(4, 0x61, 1),
        vn(4, 0x62, 1),
        vn(4, 0x65, 1),
        vn(4, 0x66, 1),
    );
    let (diff, not_lo, skip, is_zero) = (
        vn(2, 0x159e00, 4),
        vn(2, 0xb00, 1),
        vn(2, 0x2700, 1),
        vn(2, 0x158500, 1),
    );
    let zero = |size: u32| Varnode::constant(0, size);
    let at =
        |seq: u32, address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs| PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        };
    let ops = vec![
        // cmp r6, r2
        at(
            0,
            0x6dbba,
            PcodeOpcode::IntLessEqual,
            Some(tmp_cy.clone()),
            vec![r2.clone(), r6.clone()],
        ),
        at(
            1,
            0x6dbba,
            PcodeOpcode::IntSub,
            Some(diff.clone()),
            vec![r6.clone(), r2.clone()],
        ),
        at(
            2,
            0x6dbba,
            PcodeOpcode::IntEqual,
            Some(tmp_zr.clone()),
            vec![diff, zero(4)],
        ),
        at(
            3,
            0x6dbba,
            PcodeOpcode::Copy,
            Some(cy.clone()),
            vec![tmp_cy],
        ),
        at(
            4,
            0x6dbba,
            PcodeOpcode::Copy,
            Some(zr),
            vec![tmp_zr.clone()],
        ),
        // movlo r1, #0
        at(
            5,
            0x6dbbe,
            PcodeOpcode::IntEqual,
            Some(not_lo.clone()),
            vec![cy, zero(1)],
        ),
        at(
            6,
            0x6dbbe,
            PcodeOpcode::BoolNegate,
            Some(skip.clone()),
            vec![not_lo],
        ),
        at(
            7,
            0x6dbbe,
            PcodeOpcode::CBranch,
            None,
            vec![vn(3, 0x6dbc0, 4), skip],
        ),
        at(
            8,
            0x6dbbe,
            PcodeOpcode::Copy,
            Some(r1.clone()),
            vec![zero(4)],
        ),
        at(
            9,
            0x6dbbe,
            PcodeOpcode::IntEqual,
            Some(tmp_zr),
            vec![r1.clone(), zero(4)],
        ),
        // cbz r1, 0x6dbdc
        at(
            10,
            0x6dbc0,
            PcodeOpcode::IntEqual,
            Some(is_zero.clone()),
            vec![r1.clone(), zero(4)],
        ),
        at(
            11,
            0x6dbc0,
            PcodeOpcode::CBranch,
            None,
            vec![vn(3, 0x6dbdc, 4), is_zero],
        ),
    ];
    // r6 == r2 with r1 != 0 is the input the stale flag gets wrong: `cbz`
    // must fall through, and a copy of `tmpZR` sends it to 0x6dbdc.
    let inputs: Vec<Vec<(Varnode, u32)>> = [(5u32, 5u32, 1u32), (3, 5, 1), (9, 5, 1), (5, 5, 0)]
        .into_iter()
        .map(|(a, b, c)| vec![(r6.clone(), a), (r2.clone(), b), (r1.clone(), c)])
        .collect();
    let fall_through = run_local_block(&ops, &inputs[0]).expect("block terminates");
    assert!(!fall_through.contains_key(&LEFT_BLOCK_FOR));
    let optimized = assert_cse_preserves_local_block(ops, &inputs);
    assert_eq!(optimized[10].opcode, PcodeOpcode::IntEqual);
}

#[test]
fn cse_does_not_carry_an_expression_into_an_instruction_local_loop() {
    // The bit-scan shape: a backward branch re-enters the block at op 1.
    //
    // 0: t0 = a + b
    // 1: t1 = a + b             ; loop head: `a` has changed on every later pass
    // 2: acc = acc + t1
    // 3: a = a + 1
    // 4: n = n - 1
    // 5: c = n != 0
    // 6: CBRANCH -5, c          ; back to op 1
    // 7: RETURN
    let (a, b, c, n, acc) = (
        cse_vn(0x10, 4),
        cse_vn(0x20, 4),
        cse_vn(0x30, 4),
        cse_vn(0x40, 4),
        cse_vn(0x50, 4),
    );
    let (t0, t1) = (cse_vn(0x100, 4), cse_vn(0x108, 4));
    let ops = vec![
        local_op(0, PcodeOpcode::IntAdd, t0, vec![a.clone(), b.clone()]),
        local_op(
            1,
            PcodeOpcode::IntAdd,
            t1.clone(),
            vec![a.clone(), b.clone()],
        ),
        local_op(2, PcodeOpcode::IntAdd, acc.clone(), vec![acc.clone(), t1]),
        local_op(
            3,
            PcodeOpcode::IntAdd,
            a.clone(),
            vec![a.clone(), Varnode::constant(1, 4)],
        ),
        local_op(
            4,
            PcodeOpcode::IntSub,
            n.clone(),
            vec![n.clone(), Varnode::constant(1, 4)],
        ),
        local_op(
            5,
            PcodeOpcode::IntNotEqual,
            c.clone(),
            vec![n.clone(), Varnode::constant(0, 4)],
        ),
        local_cbranch(6, -5, c),
        local_return(7),
    ];
    let inputs: Vec<Vec<(Varnode, u32)>> = [1u32, 2, 3]
        .into_iter()
        .map(|trips| vec![(a.clone(), 7), (b.clone(), 5), (n.clone(), trips)])
        .collect();
    let optimized = assert_cse_preserves_local_block(ops, &inputs);
    assert_eq!(optimized[1].opcode, PcodeOpcode::IntAdd);
}

#[test]
fn cse_still_merges_repeats_on_one_side_of_an_instruction_local_merge_point() {
    // Availability restarts at the branch and at its target, it is not lost
    // for the block: a repeat that every path reaches together with its first
    // computation is still merged, inside the skipped region (ops 1-2), after
    // the merge point (ops 3-4), and in a skipped tail whose target is the
    // next block (ops 6-7).
    let (a, b, c) = (cse_vn(0x10, 4), cse_vn(0x20, 4), cse_vn(0x30, 4));
    let add = |seq: u32, out: u64| {
        local_op(
            seq,
            PcodeOpcode::IntAdd,
            cse_vn(out, 4),
            vec![a.clone(), b.clone()],
        )
    };
    let mut tail_skip = local_cbranch(5, 0, c.clone());
    tail_skip.inputs[0] = Varnode {
        space_id: 1,
        offset: LOCAL_INSN + 4,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ops = vec![
        local_cbranch(0, 3, c.clone()),
        add(1, 0x100),
        add(2, 0x108),
        add(3, 0x110),
        add(4, 0x118),
        tail_skip,
        add(6, 0x120),
        add(7, 0x128),
    ];
    let inputs: Vec<Vec<(Varnode, u32)>> = [0u32, 1]
        .into_iter()
        .map(|taken| vec![(a.clone(), 7), (b.clone(), 5), (c.clone(), taken)])
        .collect();
    // The tail skip leaves the block, which the interpreter does not model, so
    // check behaviour on the part before it and shape on the whole block.
    assert_cse_preserves_local_block(ops[..5].to_vec(), &inputs);
    let optimized = run_cse(ops);
    let opcodes: Vec<PcodeOpcode> = optimized.iter().map(|op| op.opcode).collect();
    assert_eq!(
        opcodes,
        [
            PcodeOpcode::CBranch,
            PcodeOpcode::IntAdd,
            PcodeOpcode::Copy,
            PcodeOpcode::IntAdd,
            PcodeOpcode::Copy,
            PcodeOpcode::CBranch,
            PcodeOpcode::IntAdd,
            PcodeOpcode::Copy,
        ]
    );
}

/// Generated blocks with one instruction-local branch each, forward skips and
/// counted backward loops, run through CSE and compared op for op against the
/// concrete interpreter.
#[test]
fn cse_agrees_with_concrete_execution_around_instruction_local_branches() {
    // Few registers and two opcodes, so repeated expressions are common.
    let regs: Vec<Varnode> = (0..4).map(|i| cse_vn(0x10 + 8 * i, 4)).collect();
    let cond = cse_vn(0x80, 4);
    let trips = cse_vn(0x88, 4);
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };

    let (mut blocks_rewritten, mut blocks_checked) = (0usize, 0usize);
    for case in 0..2_000 {
        let backward = case % 2 == 1;
        let len = 6 + next(4) as usize;
        // Forward: a CBRANCH at `branch` skipping to `target`. Backward: the
        // loop head is `target`, and `n -= 1; c = n != 0; CBRANCH` closes it.
        let (branch, target) = if backward {
            let target = next(3) as usize;
            (
                target + 3 + next((len - target - 3) as u64) as usize,
                target,
            )
        } else {
            let branch = next((len - 2) as u64) as usize;
            (
                branch,
                branch + 2 + next((len - branch - 2) as u64 + 1) as usize,
            )
        };
        let mut ops = Vec::new();
        for idx in 0..=len {
            let seq = idx as u32;
            let op = if idx == len {
                local_return(seq)
            } else if idx == branch {
                local_cbranch(seq, target as i64 - branch as i64, cond.clone())
            } else if backward && idx + 2 == branch {
                local_op(
                    seq,
                    PcodeOpcode::IntSub,
                    trips.clone(),
                    vec![trips.clone(), Varnode::constant(1, 4)],
                )
            } else if backward && idx + 1 == branch {
                local_op(
                    seq,
                    PcodeOpcode::IntNotEqual,
                    cond.clone(),
                    vec![trips.clone(), Varnode::constant(0, 4)],
                )
            } else {
                let opcode = [PcodeOpcode::IntAdd, PcodeOpcode::IntXor][next(2) as usize];
                let mut pick = || regs[next(regs.len() as u64) as usize].clone();
                local_op(seq, opcode, pick(), vec![pick(), pick()])
            };
            ops.push(op);
        }

        let optimized = run_cse(ops.clone());
        blocks_rewritten += usize::from(optimized != ops);
        for input in 0..4u32 {
            let mut initial: Vec<(Varnode, u32)> = regs
                .iter()
                .enumerate()
                .map(|(i, reg)| (reg.clone(), (input + 1) * (3 + 2 * i as u32)))
                .collect();
            initial.push((cond.clone(), input % 2));
            initial.push((trips.clone(), 1 + input % 3));
            let expected = run_local_block(&ops, &initial).expect("generated block terminates");
            let actual = run_local_block(&optimized, &initial);
            assert_eq!(
                actual.as_ref(),
                Some(&expected),
                "case {case}, inputs {initial:?}\nbefore: {ops:#?}\nafter: {optimized:#?}"
            );
            blocks_checked += 1;
        }
    }
    // Not vacuous: CSE still rewrites a good share of these blocks.
    assert_eq!(blocks_checked, 8_000);
    assert!(
        blocks_rewritten > 100,
        "{blocks_rewritten} blocks rewritten"
    );
}
