//! Bootstrap x86 preview tests: call-result joins, scope cancellation and dead register pieces.

use super::*;

#[test]
fn preview_branchind_default_is_the_range_guard_exit_not_the_next_block() {
    // `cmp eax, 3; ja exit; jmp [table]` with table = {case0, exit, case2,
    // exit}: the compiler fills unused entries with the default label, which
    // is the guard's out-of-range edge. The block laid out after the
    // dispatch (case0) is a real case, not the default.
    let ret = |index: u32, address: u64, value: i64| PcodeBasicBlock {
        index,
        start_address: address,
        successors: vec![],
        ops: vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Return,
            address,
            output: None,
            inputs: vec![cst(0, 4), cst(value, 4)],
            asm_mnemonic: None,
        }],
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x405000,
                successors: vec![1, 4],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x405000,
                        output: Some(uniq(0x100, 1)),
                        inputs: vec![cst(3, 4), reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x405003,
                        output: None,
                        inputs: vec![cst(0x405040, 4), uniq(0x100, 1)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x405010,
                successors: vec![2, 4, 3, 4],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x405010,
                    output: None,
                    inputs: vec![reg(0x00, 4)],
                    asm_mnemonic: Some("JMP EAX".to_string()),
                }],
            },
            ret(2, 0x405020, 10),
            ret(3, 0x405030, 30),
            ret(4, 0x405040, 99),
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    match builder
        .lower_block_terminator(1)
        .expect("terminator lowering")
    {
        LoweredTerminator::Switch {
            targets,
            default_target,
            ..
        } => {
            assert_eq!(targets, vec![0x405020, 0x405040, 0x405030, 0x405040]);
            assert_eq!(
                default_target,
                Some(0x405040),
                "the guard's out-of-range target is the default"
            );
        }
        other => panic!("expected switch terminator, got {other:?}"),
    }
}

fn single_return_function() -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x401000,
                output: None,
                inputs: vec![cst(0, 4), cst(7, 4)],
                asm_mnemonic: None,
            }],
        }],
    }
}

/// A cancelled cooperative scope must make the NIR build fail closed instead of
/// publishing a rendering; the same function under a live scope renders
/// exactly as it does with no scope at all (cancellation never changes output
/// unless it fires).
#[test]
fn cancelled_scope_fails_closed_and_live_scope_matches_unscoped_output() {
    let func = single_return_function();
    let options = preview_options_x86();

    let unscoped = render_mlil_preview(&func, "x86_ret", 0x401000, &options).expect("unscoped");

    let live = fission_core::CancellationToken::new();
    let scoped = fission_core::cancellation::with_cancellation_scope(live, || {
        render_mlil_preview(&func, "x86_ret", 0x401000, &options)
    })
    .expect("live scope");
    assert_eq!(scoped, unscoped);

    let cancelled = fission_core::CancellationToken::new();
    cancelled.cancel();
    let result = fission_core::cancellation::with_cancellation_scope(cancelled, || {
        render_mlil_preview(&func, "x86_ret", 0x401000, &options)
    });
    assert!(
        matches!(
            result,
            Err(MlilPreviewError::UnsupportedPattern("cancelled"))
        ),
        "{result:?}"
    );
}

/// A void function whose every path ends in a call nothing reads the result
/// of, with an earlier write of the return register on each path.
/// Scalar SSA merges those two writes at the join -- in the runtime lifter's
/// register space, while the return register is asked for in the ABI's -- but
/// each is overwritten by the call, so no path defines the register at the
/// `ret`. The merge is not a value to return.
#[test]
fn preview_unobserved_calls_on_every_path_make_a_void_join() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let release = || PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Call,
        address: 0x140003008,
        output: None,
        inputs: vec![cst(0x140007000, 8)],
        asm_mnemonic: Some("CALL release".to_string()),
    };
    let load_rax = |address| PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Copy,
        address,
        output: Some(runtime_reg(0x00, 8)),
        inputs: vec![runtime_reg(0x38, 8)],
        asm_mnemonic: Some("MOV RAX,RDI".to_string()),
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140003000,
                successors: vec![2, 1],
                ops: vec![
                    load_rax(0x140003000),
                    release(),
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntEqual,
                        address: 0x14000300d,
                        output: Some(uniq(0x2000, 1)),
                        inputs: vec![runtime_reg(0x30, 8), cst(255, 8)],
                        asm_mnemonic: Some("CMP SIL,0xff".to_string()),
                    },
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x140003010,
                        output: None,
                        inputs: vec![cst(0x140003030, 8), uniq(0x2000, 1)],
                        asm_mnemonic: Some("JNZ".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140003018,
                successors: vec![2],
                ops: vec![load_rax(0x140003018), release()],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x140003030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x140003030,
                        output: Some(runtime_reg(0x288, 8)),
                        inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x140003030,
                        output: None,
                        inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };
    let code = render_mlil_preview(&func, "void_join_after_calls", 0x140003000, &options)
        .expect("preview render");
    assert!(code.contains("void void_join_after_calls("), "{code}");
    assert!(!code.contains("return rax"), "{code}");
    assert!(!code.contains("rax;"), "{code}");
}

/// `slot = canary; r = first(); eax = 0; if (r == 0) eax = second();
/// <guard>; return eax`.
///
/// The `xor eax, eax` dominates the return and a call writes `eax` on one
/// path to it; the canary copied through `rax` earlier in the block offers
/// the `xor` that copy's name; the join is a guard block, not the return, so the return
/// cannot be duplicated into each predecessor. With `reset_after_second`
/// the call's result is overwritten before the join and only plain writes
/// reach it.
fn call_result_join_with_dominating_write(reset_after_second: bool) -> String {
    let base = 0x1400_1000_u64;
    let eax = reg(0x00, 4);
    let rax = reg(0x00, 8);
    let edx = reg(0x10, 4);
    let rsp = reg(0x20, 8);
    let zf = reg(0x206, 1);
    let taken = uniq(0x100, 1);
    let guard_value = uniq(0x200, 8);
    let guard_cond = uniq(0x210, 1);
    let ret_target = uniq(0x300, 8);
    let ram = |address: u64| Varnode {
        // Legacy numbering: space 0 is an address (not register space 1).
        space_id: 0,
        offset: address,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              opcode: PcodeOpcode,
              address: u64,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let call = |seq_num: u32, address: u64, target: u64| {
        op(
            seq_num,
            PcodeOpcode::Call,
            address,
            None,
            vec![cst(target as i64, 8)],
        )
    };
    let mut second_path = vec![call(7, base + 0x10, 0x1400_7100)];
    if reset_after_second {
        second_path.push(op(
            8,
            PcodeOpcode::Copy,
            base + 0x15,
            Some(eax.clone()),
            vec![cst(5, 4)],
        ));
        second_path.push(op(
            9,
            PcodeOpcode::IntZExt,
            base + 0x15,
            Some(rax.clone()),
            vec![eax.clone()],
        ));
    }
    let block =
        |index: u32, offset: u64, successors: Vec<u32>, ops: Vec<PcodeOp>| PcodeBasicBlock {
            index,
            start_address: base + offset,
            successors,
            ops,
        };
    let func = PcodeFunction {
        blocks: vec![
            block(
                0,
                0,
                vec![1, 2],
                vec![
                    // `mov rax, [canary]; mov [slot], rax`: an earlier value
                    // of the same register, written in the same block.
                    op(
                        18,
                        PcodeOpcode::Load,
                        base,
                        Some(rax.clone()),
                        vec![cst(0, 8), cst(0x1400_1808, 8)],
                    ),
                    op(
                        19,
                        PcodeOpcode::Store,
                        base,
                        None,
                        vec![cst(0, 8), cst(0x1400_1810, 8), rax.clone()],
                    ),
                    call(0, base, 0x1400_7000),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        base + 5,
                        Some(edx.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntXor,
                        base + 7,
                        Some(eax.clone()),
                        vec![eax.clone(), eax.clone()],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntZExt,
                        base + 7,
                        Some(rax.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        4,
                        PcodeOpcode::IntEqual,
                        base + 9,
                        Some(zf.clone()),
                        vec![edx.clone(), cst(0, 4)],
                    ),
                    op(
                        5,
                        PcodeOpcode::BoolNegate,
                        base + 0xb,
                        Some(taken.clone()),
                        vec![zf],
                    ),
                    op(
                        6,
                        PcodeOpcode::CBranch,
                        base + 0xb,
                        None,
                        vec![ram(base + 0x20), taken],
                    ),
                ],
            ),
            block(1, 0x10, vec![2], second_path),
            block(
                2,
                0x20,
                vec![3, 4],
                vec![
                    op(
                        10,
                        PcodeOpcode::Load,
                        base + 0x20,
                        Some(guard_value.clone()),
                        vec![cst(0, 8), cst(0x1400_1800, 8)],
                    ),
                    op(
                        11,
                        PcodeOpcode::IntNotEqual,
                        base + 0x24,
                        Some(guard_cond.clone()),
                        vec![guard_value, cst(0, 8)],
                    ),
                    op(
                        12,
                        PcodeOpcode::CBranch,
                        base + 0x24,
                        None,
                        vec![ram(base + 0x40), guard_cond],
                    ),
                ],
            ),
            block(
                3,
                0x30,
                vec![],
                vec![
                    op(
                        13,
                        PcodeOpcode::Load,
                        base + 0x30,
                        Some(ret_target.clone()),
                        vec![cst(0, 8), rsp.clone()],
                    ),
                    op(
                        14,
                        PcodeOpcode::Return,
                        base + 0x30,
                        None,
                        vec![cst(0, 8), ret_target.clone()],
                    ),
                ],
            ),
            block(
                4,
                0x40,
                vec![],
                vec![
                    call(15, base + 0x40, 0x1400_7200),
                    op(
                        16,
                        PcodeOpcode::Load,
                        base + 0x45,
                        Some(ret_target.clone()),
                        vec![cst(0, 8), rsp],
                    ),
                    op(
                        17,
                        PcodeOpcode::Return,
                        base + 0x45,
                        None,
                        vec![cst(0, 8), ret_target],
                    ),
                ],
            ),
        ],
    };
    let mut context = PreviewTypeContext::default();
    for (address, symbol) in [
        (0x1400_7000, "first"),
        (0x1400_7100, "second"),
        (0x1400_7200, "fail"),
    ] {
        context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: symbol.to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
    }
    render_mlil_preview_with_context(
        &func,
        "call_result_join",
        base,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render")
}

/// The statements that assign `name`, one per line of `code`.
fn assignments_to<'c>(code: &'c str, name: &str) -> Vec<&'c str> {
    let prefix = format!("{name} = ");
    code.lines()
        .map(str::trim)
        .filter(|line| line.starts_with(&prefix))
        .collect()
}

#[test]
fn a_call_result_joining_a_dominating_write_reaches_the_return() {
    let code = call_result_join_with_dominating_write(false);
    // On the path through `second`, its result is what the function returns.
    let returned = code
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("return ")?.strip_suffix(';'))
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("no value is returned:\n{code}"));
    assert!(
        assignments_to(&code, returned)
            .iter()
            .any(|line| line.contains("second(")),
        "`{returned}` is returned but never takes `second`'s result:\n{code}"
    );
}

#[test]
fn a_call_result_overwritten_before_the_join_does_not_reach_the_return() {
    let code = call_result_join_with_dominating_write(true);
    let returned = code
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("return ")?.strip_suffix(';'))
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("no value is returned:\n{code}"));
    assert!(
        !assignments_to(&code, returned)
            .iter()
            .any(|line| line.contains("second(")),
        "`second`'s result is overwritten before the join:\n{code}"
    );
}

/// `rdx = &table; if (p == rdx) return 0; for (;;) { rdx = zext(*p);
/// if (dl < 0x41) dl += 0x20; acc += rdx; p++; if (dl == 0x20) return acc; }`.
///
/// The register is read as a whole, as its low byte, and as a mix of the
/// two, so the scalar SSA splits it into a low byte and the bytes above, and
/// a full write defines both pieces. The first write is read only by the
/// compare, which reads its whole value; every path from it reaches the
/// loop's full redefinition, or a return, before any read of either piece.
/// The return block computes a parity flag, which lowers to an intrinsic
/// call. With `call_before_loop` a real call sits on the way to the loop.
fn dead_register_pieces_before_a_full_redefinition(call_before_loop: bool) -> String {
    let base = 0x1400_1000_u64;
    let rax = reg(0x00, 8);
    let rdx = reg(0x10, 8);
    let dl = reg(0x10, 1);
    let rsp = reg(0x20, 8);
    let rdi = reg(0x38, 8);
    let zf = reg(0x206, 1);
    let byte = uniq(0x100, 1);
    let lower = uniq(0x108, 1);
    let done = uniq(0x110, 1);
    let low_byte = uniq(0x118, 8);
    let bits = uniq(0x120, 1);
    let odd = uniq(0x128, 1);
    let pf = reg(0x202, 1);
    let ret_target = uniq(0x300, 8);
    let ram = |address: u64| Varnode {
        // Legacy numbering: space 0 is an address (not register space 1).
        space_id: 0,
        offset: address,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              opcode: PcodeOpcode,
              address: u64,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let block =
        |index: u32, offset: u64, successors: Vec<u32>, ops: Vec<PcodeOp>| PcodeBasicBlock {
            index,
            start_address: base + offset,
            successors,
            ops,
        };
    let branch = |seq_num: u32, address: u64, target: u64| {
        op(
            seq_num,
            PcodeOpcode::Branch,
            address,
            None,
            vec![ram(base + target)],
        )
    };
    let func = PcodeFunction {
        blocks: vec![
            // `xor eax, eax; lea rdx, [table]; cmp rdi, rdx; je done`
            block(
                0,
                0,
                vec![1, 5],
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        base,
                        Some(rax.clone()),
                        vec![cst(0, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        base + 2,
                        Some(rdx.clone()),
                        vec![cst(0x1400_1800, 8)],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntEqual,
                        base + 9,
                        Some(zf.clone()),
                        vec![rdi.clone(), rdx.clone()],
                    ),
                    op(
                        3,
                        PcodeOpcode::CBranch,
                        base + 0xc,
                        None,
                        vec![ram(base + 0x50), zf.clone()],
                    ),
                ],
            ),
            block(1, 0x10, vec![2], {
                let mut ops = Vec::new();
                if call_before_loop {
                    ops.push(op(
                        17,
                        PcodeOpcode::Call,
                        base + 0x10,
                        None,
                        vec![cst(0x1400_7000, 8)],
                    ));
                }
                ops.push(branch(4, base + 0x15, 0x20));
                ops
            }),
            // loop: `movzx edx, byte [rdi]; cmp dl, 0x41; jae join`
            block(
                2,
                0x20,
                vec![3, 4],
                vec![
                    op(
                        5,
                        PcodeOpcode::Load,
                        base + 0x20,
                        Some(byte.clone()),
                        vec![cst(0, 8), rdi.clone()],
                    ),
                    op(
                        6,
                        PcodeOpcode::IntZExt,
                        base + 0x20,
                        Some(rdx.clone()),
                        vec![byte],
                    ),
                    op(
                        7,
                        PcodeOpcode::IntLess,
                        base + 0x23,
                        Some(lower.clone()),
                        vec![dl.clone(), cst(0x41, 1)],
                    ),
                    op(
                        8,
                        PcodeOpcode::BoolNegate,
                        base + 0x26,
                        Some(zf.clone()),
                        vec![lower],
                    ),
                    op(
                        9,
                        PcodeOpcode::CBranch,
                        base + 0x26,
                        None,
                        vec![ram(base + 0x30), zf.clone()],
                    ),
                ],
            ),
            // `add dl, 0x20`
            block(
                3,
                0x28,
                vec![4],
                vec![op(
                    10,
                    PcodeOpcode::IntAdd,
                    base + 0x28,
                    Some(dl.clone()),
                    vec![dl.clone(), cst(0x20, 1)],
                )],
            ),
            // join: `add rax, rdx; inc rdi; cmp dl, 0x20; jne loop`
            block(
                4,
                0x30,
                vec![2, 5],
                vec![
                    op(
                        11,
                        PcodeOpcode::IntAdd,
                        base + 0x30,
                        Some(rax.clone()),
                        vec![rax.clone(), rdx.clone()],
                    ),
                    op(
                        12,
                        PcodeOpcode::IntAdd,
                        base + 0x33,
                        Some(rdi.clone()),
                        vec![rdi.clone(), cst(1, 8)],
                    ),
                    op(
                        13,
                        PcodeOpcode::IntNotEqual,
                        base + 0x37,
                        Some(done.clone()),
                        vec![dl, cst(0x20, 1)],
                    ),
                    op(
                        14,
                        PcodeOpcode::CBranch,
                        base + 0x3a,
                        None,
                        vec![ram(base + 0x20), done],
                    ),
                ],
            ),
            // `ret`, after an instruction that also sets the parity flag
            block(
                5,
                0x50,
                vec![],
                vec![
                    op(
                        18,
                        PcodeOpcode::IntAnd,
                        base + 0x4c,
                        Some(low_byte.clone()),
                        vec![rax.clone(), cst(0xff, 8)],
                    ),
                    op(
                        19,
                        PcodeOpcode::PopCount,
                        base + 0x4c,
                        Some(bits.clone()),
                        vec![low_byte],
                    ),
                    op(
                        20,
                        PcodeOpcode::IntAnd,
                        base + 0x4c,
                        Some(odd.clone()),
                        vec![bits, cst(1, 1)],
                    ),
                    op(
                        21,
                        PcodeOpcode::IntEqual,
                        base + 0x4c,
                        Some(pf),
                        vec![odd, cst(0, 1)],
                    ),
                    op(
                        15,
                        PcodeOpcode::Load,
                        base + 0x50,
                        Some(ret_target.clone()),
                        vec![cst(0, 8), rsp],
                    ),
                    op(
                        16,
                        PcodeOpcode::Return,
                        base + 0x50,
                        None,
                        vec![cst(0, 8), ret_target],
                    ),
                ],
            ),
        ],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x1400_7000,
        CallTargetRef {
            address: Some(0x1400_7000),
            symbol: "reset".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    render_mlil_preview_with_context(
        &func,
        "dead_register_pieces",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render")
}

/// `0x1400_1800`'s bytes above the lowest, as the upper piece holds them.
const TABLE_UPPER_PIECE: &str = "1310744";

#[test]
fn a_register_piece_overwritten_before_any_read_is_not_emitted() {
    let code = dead_register_pieces_before_a_full_redefinition(false);
    let (before_loop, loop_body) = code.split_once("do {").expect("the loop");
    // The table address is compared and then dead: none of its pieces --
    // its low byte as `rdx`, the bytes above as a temporary -- is stored.
    assert!(!code.contains(TABLE_UPPER_PIECE), "{code}");
    // Every value stored before the loop is read later.
    for line in before_loop.lines() {
        let Some((name, _)) = line.trim().split_once(" = ") else {
            continue;
        };
        if !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let read_later = code[code.find(line).expect("line") + line.len()..]
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| word == name);
        assert!(read_later, "`{name}` is stored and never read:\n{code}");
    }
    // The loop's own pieces are read by the sum, which mixes the low byte
    // the `if` may rewrite with the bytes above it, and stay.
    assert!(
        loop_body.lines().any(|line| line
            .trim()
            .split_once(" = (uchar)")
            .is_some_and(|(name, _)| { name.chars().all(|c| c.is_alphanumeric() || c == '_') })),
        "{code}"
    );
    assert!(loop_body.contains("<< 8"), "{code}");
}

#[test]
fn a_register_piece_live_at_a_call_is_kept() {
    // A call may still take the register as an argument once its arity is
    // recovered, so a piece reaching one is not dropped.
    let code = dead_register_pieces_before_a_full_redefinition(true);
    assert!(code.contains("reset("), "{code}");
    assert!(code.contains(TABLE_UPPER_PIECE), "{code}");
}
