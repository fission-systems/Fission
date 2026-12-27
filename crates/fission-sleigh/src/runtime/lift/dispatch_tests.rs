use super::*;

fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn konst(value: u64) -> Varnode {
    Varnode {
        space_id: 0,
        offset: value,
        size: 8,
        is_constant: true,
        constant_val: value as i64,
    }
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// The x86-64 GCC `-O0` dispatch, as p-code:
///
/// ```text
/// lea    rdx,[rax*4]          ; index * 4
/// lea    rax,[rip+TABLE]
/// mov    eax,DWORD PTR [rdx+rax*1]
/// cdqe
/// lea    rdx,[rip+TABLE]
/// add    rax,rdx
/// jmp    rax
/// ```
fn gcc_displacement_dispatch(table: u64) -> Vec<PcodeOp> {
    let index = vn(2, 0x100, 8);
    let scaled = vn(4, 0x10, 8);
    let base = vn(4, 0x20, 8);
    let addr = vn(4, 0x30, 8);
    let entry = vn(4, 0x40, 8);
    let target = vn(4, 0x50, 8);
    vec![
        op(
            PcodeOpcode::IntMult,
            Some(scaled.clone()),
            vec![index, konst(4)],
        ),
        op(PcodeOpcode::Copy, Some(base.clone()), vec![konst(table)]),
        op(
            PcodeOpcode::IntAdd,
            Some(addr.clone()),
            vec![scaled, base.clone()],
        ),
        op(PcodeOpcode::Load, Some(entry.clone()), vec![konst(3), addr]),
        op(
            PcodeOpcode::IntSExt,
            Some(entry.clone()),
            vec![entry.clone()],
        ),
        op(PcodeOpcode::IntAdd, Some(target.clone()), vec![entry, base]),
        op(PcodeOpcode::BranchInd, None, vec![target]),
    ]
}

#[test]
fn a_displacement_dispatch_names_its_table_and_its_base() {
    let value = dispatch_at_branch(&gcc_displacement_dispatch(0x1e494))
        .expect("the block ends in BranchInd");
    assert_eq!(value.table, Some(0x1e494), "table address");
    assert_eq!(value.added_const, Some(0x1e494), "displacement base");
    assert_eq!(
        value.table_scale,
        Some(4),
        "entry width, from the index stride"
    );
}

/// `mov rax,[rip+X]; jmp rax` -- a pointer, not a table. It has a constant
/// address and no index, and accepting it as a two-case table is how
/// `.rodata` that happens to hold two in-function values sent the decoder
/// into the middle of an instruction.
#[test]
fn a_plain_pointer_load_is_not_a_table() {
    let slot = vn(4, 0x10, 8);
    let ops = vec![
        op(
            PcodeOpcode::Load,
            Some(slot.clone()),
            vec![konst(3), konst(0x20e90)],
        ),
        op(PcodeOpcode::BranchInd, None, vec![slot]),
    ];
    let value = dispatch_at_branch(&ops).expect("the block ends in BranchInd");
    assert_eq!(value.table, Some(0x20e90), "the address is still visible");
    assert_eq!(
        value.table_scale, None,
        "but with no index the reader must refuse it"
    );
}

/// A block with no computed jump has nothing to say.
#[test]
fn a_block_without_an_indirect_branch_reports_nothing() {
    let out = vn(4, 0x10, 8);
    let ops = vec![op(PcodeOpcode::Copy, Some(out), vec![konst(7)])];
    assert!(dispatch_at_branch(&ops).is_none());
}

/// Scaling by one is still scaling: `[base + index*1]` lifts to an
/// `IntMult` by the constant 1, and treating that as opaque hid the table.
#[test]
fn a_stride_of_one_still_leaves_the_base_visible() {
    let index = vn(2, 0x100, 8);
    let scaled = vn(4, 0x10, 8);
    let base = vn(4, 0x20, 8);
    let addr = vn(4, 0x30, 8);
    let entry = vn(4, 0x40, 8);
    let ops = vec![
        op(PcodeOpcode::Copy, Some(base.clone()), vec![konst(0x1000)]),
        op(
            PcodeOpcode::IntMult,
            Some(scaled.clone()),
            vec![base, konst(1)],
        ),
        op(
            PcodeOpcode::IntMult,
            Some(addr.clone()),
            vec![index, konst(8)],
        ),
        op(
            PcodeOpcode::IntAdd,
            Some(addr.clone()),
            vec![addr.clone(), scaled],
        ),
        op(PcodeOpcode::Load, Some(entry.clone()), vec![konst(3), addr]),
        op(PcodeOpcode::BranchInd, None, vec![entry]),
    ];
    let value = dispatch_at_branch(&ops).expect("the block ends in BranchInd");
    assert_eq!(value.table, Some(0x1000));
    assert_eq!(value.table_scale, Some(8));
}

/// Index scaling via bit shift (e.g. `shl index, 2` on ARM/RISC-V/x86)
/// must be recognized as scaling by `1 << shift`.
#[test]
fn shift_based_index_scaling_recovers_table_and_stride() {
    let index = vn(2, 0x100, 8);
    let scaled = vn(4, 0x10, 8);
    let base = vn(4, 0x20, 8);
    let addr = vn(4, 0x30, 8);
    let entry = vn(4, 0x40, 8);
    let ops = vec![
        op(PcodeOpcode::Copy, Some(base.clone()), vec![konst(0x40000)]),
        // index << 2 -> scale of 4
        op(
            PcodeOpcode::IntLeft,
            Some(scaled.clone()),
            vec![index, konst(2)],
        ),
        op(PcodeOpcode::IntAdd, Some(addr.clone()), vec![base, scaled]),
        op(PcodeOpcode::Load, Some(entry.clone()), vec![konst(3), addr]),
        op(PcodeOpcode::BranchInd, None, vec![entry]),
    ];
    let value = dispatch_at_branch(&ops).expect("the block ends in BranchInd");
    assert_eq!(value.table, Some(0x40000));
    assert_eq!(value.table_scale, Some(4));
}

/// When a block ends with BranchInd followed by trailing operations
/// (e.g. delay slots, stack adjustments), `attach_inferred_indirect_edges`
/// must still connect the block to its inferred indirect successors.
#[test]
fn attach_inferred_indirect_edges_connects_blocks_with_trailing_ops() {
    let entry = vn(4, 0x40, 8);
    let block0 = PcodeBasicBlock {
        index: 0,
        start_address: 0x1000,
        ops: vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::BranchInd,
                output: None,
                inputs: vec![entry],
                address: 0x1004,
                asm_mnemonic: None,
            },
            // Trailing op (e.g. delay slot op or cleanup)
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Copy,
                output: Some(vn(4, 0x50, 8)),
                inputs: vec![konst(0)],
                address: 0x1008,
                asm_mnemonic: None,
            },
        ],
        successors: Vec::new(),
    };
    let block1 = PcodeBasicBlock {
        index: 1,
        start_address: 0x2000,
        ops: Vec::new(),
        successors: Vec::new(),
    };
    let block2 = PcodeBasicBlock {
        index: 2,
        start_address: 0x2050,
        ops: Vec::new(),
        successors: Vec::new(),
    };
    let mut func = PcodeFunction {
        blocks: vec![block0, block1, block2],
    };
    let mut edges = BTreeMap::new();
    // The BranchInd is at address 0x1004
    edges.insert(0x1004, vec![0x2000, 0x2050]);

    attach_inferred_indirect_edges(&mut func, &edges);

    assert_eq!(func.blocks[0].successors, vec![1, 2]);
}

/// A function with two switches: the CFG builder gave each `BranchInd` the
/// union of every indirect target, so each dispatcher also reached the
/// other switch's case bodies. Attaching a dispatch's own resolved
/// targets must leave it with exactly those successors.
#[test]
fn attach_inferred_indirect_edges_replaces_the_broadcast_union_with_the_dispatchs_own_targets() {
    let dispatch = |index: u32, start: u64, at: u64| PcodeBasicBlock {
        index,
        start_address: start,
        ops: vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::BranchInd,
            output: None,
            inputs: vec![vn(4, 0x40, 8)],
            address: at,
            asm_mnemonic: None,
        }],
        // What `build_instruction_cfg_snapshot` produces: the union.
        successors: vec![2, 3, 4, 5],
    };
    let leaf = |index: u32, start: u64| PcodeBasicBlock {
        index,
        start_address: start,
        ops: Vec::new(),
        successors: Vec::new(),
    };
    let mut func = PcodeFunction {
        blocks: vec![
            dispatch(0, 0x1000, 0x1004),
            dispatch(1, 0x1100, 0x1104),
            leaf(2, 0x2000),
            leaf(3, 0x2050),
            leaf(4, 0x3000),
            leaf(5, 0x3050),
        ],
    };
    let edges = BTreeMap::from([
        (0x1004, vec![0x2000, 0x2050]),
        (0x1104, vec![0x3000, 0x3050]),
    ]);

    attach_inferred_indirect_edges(&mut func, &edges);

    assert_eq!(func.blocks[0].successors, vec![2, 3]);
    assert_eq!(func.blocks[1].successors, vec![4, 5]);
}

#[test]
fn index_mask_and_int2comp_low_bit_clear_recover_absolute_table() {
    let reg = |off, size| vn(4, off, size);
    let unique = |off, size| vn(2, off, size);
    let cst = |value: u64, size| Varnode {
        size,
        ..konst(value)
    };
    let idx = reg(0x10, 4);
    let tmp = reg(0x04, 4);
    let base = reg(0x0c, 4);
    let mask = unique(0x1c00, 4);
    let target = reg(0x80, 4);
    let ops = vec![
        op(PcodeOpcode::IntAnd, Some(tmp.clone()), vec![idx, cst(7, 4)]),
        op(
            PcodeOpcode::IntLeft,
            Some(tmp.clone()),
            vec![tmp.clone(), cst(2, 4)],
        ),
        op(
            PcodeOpcode::IntLeft,
            Some(base.clone()),
            vec![cst(1, 4), cst(16, 4)],
        ),
        op(
            PcodeOpcode::IntAdd,
            Some(tmp.clone()),
            vec![tmp.clone(), base],
        ),
        op(
            PcodeOpcode::IntAdd,
            Some(tmp.clone()),
            vec![tmp.clone(), cst(0x168, 4)],
        ),
        op(
            PcodeOpcode::Load,
            Some(tmp.clone()),
            vec![cst(3, 8), tmp.clone()],
        ),
        op(PcodeOpcode::Int2Comp, Some(mask.clone()), vec![cst(2, 4)]),
        op(
            PcodeOpcode::IntAnd,
            Some(mask.clone()),
            vec![mask.clone(), tmp],
        ),
        op(PcodeOpcode::Copy, Some(target.clone()), vec![mask]),
        op(PcodeOpcode::BranchInd, None, vec![target]),
    ];

    let value = dispatch_at_branch(&ops).expect("dispatch recovered");
    assert_eq!(value.table, Some(0x10168));
    assert_eq!(value.table_scale, Some(4));
    assert_eq!(value.entry_width, Some(4));
    assert!(value.target_clears_low_bit);
    assert!(!value.index_exact);
}

#[test]
fn constant_and_shift_amount_with_masked_index_recovers_absolute_table() {
    let reg = |off, size| vn(5, off, size);
    let unique = |off, size| vn(2, off, size);
    let cst = |value: u64, size| Varnode {
        size,
        ..konst(value)
    };
    let idx = reg(0x120, 8);
    let base = reg(0x130, 8);
    let shift = unique(0x49b00, 1);
    let ptr = unique(0x700, 8);
    let ops = vec![
        op(
            PcodeOpcode::IntAnd,
            Some(idx.clone()),
            vec![idx.clone(), cst(7, 8)],
        ),
        op(
            PcodeOpcode::IntAnd,
            Some(shift.clone()),
            vec![cst(3, 1), cst(0x3f, 1)],
        ),
        op(
            PcodeOpcode::IntLeft,
            Some(idx.clone()),
            vec![idx.clone(), shift],
        ),
        op(
            PcodeOpcode::Copy,
            Some(base.clone()),
            vec![cst(0x1000000, 8)],
        ),
        op(
            PcodeOpcode::IntAdd,
            Some(base.clone()),
            vec![base.clone(), cst(0x158, 8)],
        ),
        op(
            PcodeOpcode::IntAdd,
            Some(ptr.clone()),
            vec![idx, base.clone()],
        ),
        op(PcodeOpcode::Load, Some(base.clone()), vec![cst(3, 8), ptr]),
        op(PcodeOpcode::BranchInd, None, vec![base]),
    ];

    let value = dispatch_at_branch(&ops).expect("dispatch recovered");
    assert_eq!(value.table, Some(0x1000158));
    assert_eq!(value.table_scale, Some(8));
    assert_eq!(value.entry_width, Some(8));
    assert!(!value.index_exact);
}

#[test]
fn resolve_straight_line_const_target_handles_jmp_reg_and_push_ret() {
    let reg = |offset: u64| Varnode {
        space_id: 4,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset: u64| Varnode {
        space_id: 2,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let c = |val: i64| Varnode::constant(val, 8);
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
    let (rax, rsp, rip) = (reg(0x0), reg(0x20), reg(0x288));
    let bytes = [0u8; 32];

    // jmp_reg: mov rax, 0x100a; add rax, 5; jmp rax -> 0x100f
    let decoded_jmp = BTreeMap::from([
        (
            0x1000,
            vec![op(
                0,
                0x1000,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![c(0x100a)],
            )],
        ),
        (
            0x1007,
            vec![op(
                1,
                0x1007,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), c(5)],
            )],
        ),
    ]);
    let jmp_ops = vec![op(
        2,
        0x100b,
        PcodeOpcode::BranchInd,
        None,
        vec![rax.clone()],
    )];
    assert_eq!(
        super::jump_table::resolve_straight_line_const_target(
            &rax,
            &decoded_jmp,
            &BTreeMap::from([(0x1000, 7), (0x1007, 4)]),
            &jmp_ops,
            0x100b,
            0x1000,
            &bytes,
        ),
        Some(0x100f)
    );

    assert_eq!(
        super::jump_table::resolve_straight_line_const_target(
            &rax,
            &decoded_jmp,
            &BTreeMap::from([(0x1000, 6), (0x1007, 4)]),
            &jmp_ops,
            0x100b,
            0x1000,
            &bytes
        ),
        None
    );
    // push_ret: mov rax, 0x100b; push rax; ret -> 0x100b
    let decoded_push = BTreeMap::from([
        (
            0x1000,
            vec![op(
                0,
                0x1000,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![c(0x100b)],
            )],
        ),
        (
            0x1007,
            vec![
                op(
                    1,
                    0x1007,
                    PcodeOpcode::Copy,
                    Some(tmp(0x10)),
                    vec![rax.clone()],
                ),
                op(
                    2,
                    0x1007,
                    PcodeOpcode::IntSub,
                    Some(rsp.clone()),
                    vec![rsp.clone(), c(8)],
                ),
                op(
                    3,
                    0x1007,
                    PcodeOpcode::Store,
                    None,
                    vec![c(3), rsp.clone(), tmp(0x10)],
                ),
            ],
        ),
    ]);
    let ret_ops = vec![
        op(
            4,
            0x1008,
            PcodeOpcode::Load,
            Some(rip.clone()),
            vec![c(3), rsp.clone()],
        ),
        op(
            5,
            0x1008,
            PcodeOpcode::IntAdd,
            Some(rsp.clone()),
            vec![rsp, c(8)],
        ),
        op(6, 0x1008, PcodeOpcode::Return, None, vec![rip.clone()]),
    ];
    assert_eq!(
        super::jump_table::resolve_straight_line_const_target(
            &rip,
            &decoded_push,
            &BTreeMap::from([(0x1000, 7), (0x1007, 1)]),
            &ret_ops,
            0x1008,
            0x1000,
            &bytes,
        ),
        Some(0x100b)
    );

    // Negative control: an intervening Call blocks constant propagation.
    let mut partial = decoded_jmp.clone();
    partial.get_mut(&0x1007).unwrap().push(op(
        8,
        0x1007,
        PcodeOpcode::Copy,
        Some(Varnode {
            size: 1,
            ..rax.clone()
        }),
        vec![Varnode::constant(0, 1)],
    ));
    assert_eq!(
        super::jump_table::resolve_straight_line_const_target(
            &rax,
            &partial,
            &BTreeMap::from([(0x1000, 7), (0x1007, 4)]),
            &jmp_ops,
            0x100b,
            0x1000,
            &bytes
        ),
        None
    );
    let mut with_call = decoded_jmp;
    with_call.insert(
        0x1009,
        vec![op(9, 0x1009, PcodeOpcode::Call, None, vec![c(0x2000)])],
    );
    assert_eq!(
        super::jump_table::resolve_straight_line_const_target(
            &rax,
            &with_call,
            &BTreeMap::from([(0x1000, 7), (0x1007, 2), (0x1009, 2)]),
            &jmp_ops,
            0x100b,
            0x1000,
            &bytes,
        ),
        None
    );
}
