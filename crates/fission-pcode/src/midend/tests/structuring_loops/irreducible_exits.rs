//! Irreducible two-head cycles and loop exits through empty blocks.

use super::*;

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
        stats.loop_while_subgraph_lowered_count == 0
            || stats.loop_lowering_reentry_declined_count >= 1,
        "the cycle between the two heads must either take linear structuring directly or be cut by \
         declining a re-entry, not by exhausting the work budget"
    );
}

#[test]
fn two_entry_irreducible_loop_preserves_backedge_and_counter_via_ssa() {
    let mut options = MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let r = |offset: u64, size: u32| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let (rdi, edi) = (r(0x38, 8), r(0x38, 4));
    let (rsi, esi) = (r(0x30, 8), r(0x30, 4));
    let (rcx, ecx) = (r(0x08, 8), r(0x08, 4));
    let (rax, eax) = (r(0x00, 8), r(0x00, 4));
    let t = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              address: u64,
              opcode: PcodeOpcode,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    // Mirrors:
    //   if (a & 1) goto mid;
    // top: s += 3; s ^= s << 1;
    // mid: s += a; if (--k > 0) goto top;
    //   return s;
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![
                    op(
                        0,
                        0x1000,
                        PcodeOpcode::Copy,
                        Some(eax.clone()),
                        vec![Varnode::constant(0, 4)],
                    ),
                    op(
                        1,
                        0x1000,
                        PcodeOpcode::IntZExt,
                        Some(rax.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        2,
                        0x1002,
                        PcodeOpcode::Copy,
                        Some(ecx.clone()),
                        vec![esi.clone()],
                    ),
                    op(
                        3,
                        0x1002,
                        PcodeOpcode::IntZExt,
                        Some(rcx.clone()),
                        vec![ecx.clone()],
                    ),
                    op(
                        4,
                        0x1004,
                        PcodeOpcode::IntAnd,
                        Some(t(0x10, 4)),
                        vec![edi.clone(), Varnode::constant(1, 4)],
                    ),
                    op(
                        5,
                        0x1004,
                        PcodeOpcode::IntNotEqual,
                        Some(t(0x11, 1)),
                        vec![t(0x10, 4), Varnode::constant(0, 4)],
                    ),
                    op(
                        6,
                        0x1004,
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(0x1020, 8), t(0x11, 1)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![2],
                ops: vec![
                    op(
                        7,
                        0x1010,
                        PcodeOpcode::IntAdd,
                        Some(t(0x20, 4)),
                        vec![eax.clone(), Varnode::constant(3, 4)],
                    ),
                    op(
                        8,
                        0x1012,
                        PcodeOpcode::IntLeft,
                        Some(t(0x21, 4)),
                        vec![t(0x20, 4), Varnode::constant(1, 4)],
                    ),
                    op(
                        9,
                        0x1014,
                        PcodeOpcode::IntXor,
                        Some(eax.clone()),
                        vec![t(0x20, 4), t(0x21, 4)],
                    ),
                    op(
                        10,
                        0x1014,
                        PcodeOpcode::IntZExt,
                        Some(rax.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        11,
                        0x1016,
                        PcodeOpcode::Copy,
                        Some(ecx.clone()),
                        vec![esi.clone()],
                    ),
                    op(
                        12,
                        0x1016,
                        PcodeOpcode::IntZExt,
                        Some(rcx.clone()),
                        vec![ecx.clone()],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![1, 3],
                ops: vec![
                    op(
                        13,
                        0x1020,
                        PcodeOpcode::IntAdd,
                        Some(eax.clone()),
                        vec![eax.clone(), edi],
                    ),
                    op(
                        14,
                        0x1020,
                        PcodeOpcode::IntZExt,
                        Some(rax.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        15,
                        0x1022,
                        PcodeOpcode::IntSub,
                        Some(esi.clone()),
                        vec![ecx.clone(), Varnode::constant(1, 4)],
                    ),
                    op(16, 0x1022, PcodeOpcode::IntZExt, Some(rsi), vec![esi]),
                    op(
                        17,
                        0x1024,
                        PcodeOpcode::IntSLess,
                        Some(t(0x30, 1)),
                        vec![Varnode::constant(1, 4), ecx],
                    ),
                    op(
                        18,
                        0x1024,
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(0x1010, 8), t(0x30, 1)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                successors: Vec::new(),
                ops: vec![op(
                    19,
                    0x1030,
                    PcodeOpcode::Return,
                    None,
                    vec![Varnode::constant(0, 8)],
                )],
            },
        ],
    };
    let _ = (rdi, rcx, rax);
    let output = render_nir_with_context_output(&pcode, "irred", 0x1000, &options, None, None)
        .expect("render irred");
    let code = output.code;
    assert!(
        code.contains("goto block_1010;") && code.contains("block_1010:"),
        "irreducible back-edge must be preserved as a goto:\n{code}"
    );
    assert!(
        code.contains("- 1") || code.contains("+= -1") || code.contains("-= 1"),
        "loop counter decrement must be preserved:\n{code}"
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
