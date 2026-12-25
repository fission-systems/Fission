use super::*;

/// A SLEIGH `goto <label>` names an op of its own instruction, and Ghidra
/// emits that destination in the constant space as a signed op delta
/// (`LabelSymbol::getVarnode`). Every consumer reads it that way: it is how
/// they tell an instruction-internal skip from a machine branch. If the
/// lifter turns the delta into a code-space varnode instead, `csel`'s skip
/// reads as "branch to address 2" and the decompiler prints a call to it.
#[test]
fn instruction_internal_label_branches_are_constant_space_op_deltas() {
    let cases: [(&str, &[u8]); 3] = [
        // cmp w0,#0 ; csel w0,wzr,w8,mi ; ret
        (
            "AARCH64",
            &[
                0x1f, 0x00, 0x00, 0x71, 0xe0, 0x43, 0x88, 0x1a, 0xc0, 0x03, 0x5f, 0xd6,
            ],
        ),
        // tzcnt eax,eax ; ret   and   bsf eax,eax ; ret
        ("x86-64", &[0xf3, 0x0f, 0xbc, 0xc0, 0xc3]),
        ("x86-64", &[0x0f, 0xbc, 0xc0, 0xc3]),
    ];
    for (language, bytes) in cases {
        let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
        let function = frontend.lift_raw_pcode_function(bytes, 0x1000).unwrap();
        let ops: Vec<&PcodeOp> = function.blocks.iter().flat_map(|b| b.ops.iter()).collect();
        let mut checked = 0;
        for op in ops
            .iter()
            .filter(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
        {
            let dest = &op.inputs[0];
            // The only branches in these instructions are label branches.
            assert!(
                dest.is_constant && dest.space_id == 0,
                "{language} {:?} seq {}: label destination must be a constant-space delta, got {dest:?}",
                op.opcode,
                op.seq_num
            );
            let target_seq = relative_pcode_target_seq(op, dest)
                .unwrap_or_else(|| panic!("{language}: delta {dest:?} names no op"));
            assert!(
                ops.iter()
                    .any(|c| c.address == op.address && c.seq_num == target_seq),
                "{language}: seq {} targets seq {target_seq}, which is not an op of its instruction",
                op.seq_num
            );
            checked += 1;
        }
        assert!(checked > 0, "{language}: no label branch was lifted");
    }
}

#[test]
fn direct_pcode_branch_target_rejects_constant_space_op_deltas() {
    let cond = Varnode {
        space_id: 2,
        offset: 0x200,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let rel_forward = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CBranch,
        address: 0x0,
        output: None,
        inputs: vec![Varnode::constant(2, 4), cond.clone()],
        asm_mnemonic: None,
    };
    let rel_backward = PcodeOp {
        seq_num: 4,
        opcode: PcodeOpcode::Branch,
        address: 0x0,
        output: None,
        inputs: vec![Varnode::constant(-2, 4)],
        asm_mnemonic: None,
    };
    let ram_branch = PcodeOp {
        seq_num: 1,
        opcode: PcodeOpcode::Branch,
        address: 0x0,
        output: None,
        inputs: vec![Varnode {
            space_id: 3,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        }],
        asm_mnemonic: None,
    };

    assert_eq!(direct_pcode_branch_target(&rel_forward), None);
    assert_eq!(direct_pcode_branch_target(&rel_backward), None);
    assert_eq!(direct_pcode_branch_target(&ram_branch), Some(0x10));

    // At address 0x0 with 2-byte instruction (fallthrough=0x2), a constant op delta of +2
    // that resolves within the same instruction must not count as exiting to fallthrough.
    let ops = vec![
        rel_forward,
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Copy,
            address: 0x0,
            output: Some(cond.clone()),
            inputs: vec![Varnode::constant(1, 1)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::Return,
            address: 0x0,
            output: None,
            inputs: vec![],
            asm_mnemonic: None,
        },
    ];
    assert!(!instruction_cbranch_exits_to_fallthrough(&ops, 0x2));
}

#[test]
fn lifting_at_entry_address_zero_does_not_enqueue_relative_op_deltas_as_addresses() {
    fn lifted_addresses(pcode: &fission_pcode_ir::PcodeFunction) -> Vec<u64> {
        let mut addrs: Vec<u64> = pcode
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter().map(|op| op.address))
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs
    }

    let x86 = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    // tzcnt eax, eax (4 bytes, contains forward & backward label branches) ; ret (1 byte)
    let x86_bytes = [0xf3u8, 0x0f, 0xbc, 0xc0, 0xc3];
    let x86_lifted = x86.lift_raw_pcode_function(&x86_bytes, 0x0).unwrap();
    assert_eq!(lifted_addresses(&x86_lifted), vec![0x0, 0x4]);

    let aarch64 = RuntimeSleighFrontend::new_for_language("AARCH64").unwrap();
    // csel w0, wzr, w8, mi (4 bytes, label branch) ; ret (4 bytes)
    let a64_bytes = [0xe0u8, 0x43, 0x88, 0x1a, 0xc0, 0x03, 0x5f, 0xd6];
    let a64_lifted = aarch64.lift_raw_pcode_function(&a64_bytes, 0x0).unwrap();
    assert_eq!(lifted_addresses(&a64_lifted), vec![0x0, 0x4]);
}

/// `rep stosq` is a loop inside one instruction: `if (rcx == 0) goto
/// inst_next; rcx--; *rdi = rax; rdi += 8; goto inst_start`. Its exit test
/// and its back edge are both control exits, so the block must end at the
/// exit test: one piece exits to the next instruction or continues into
/// the body, the body branches back to the test. Left as one block, the
/// exit test read as a skip to the end of the block and the loop had no
/// way out.
#[test]
fn repeat_prefix_ends_the_block_at_its_exit_test() {
    let x86 = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    // rep stosq ; ret
    let bytes = [0xf3u8, 0x48, 0xab, 0xc3];
    let lifted = x86.lift_raw_pcode_function(&bytes, 0x1000).unwrap();
    let blocks = &lifted.blocks;
    let shape: Vec<(u64, Option<PcodeOpcode>, Vec<u32>)> = blocks
        .iter()
        .map(|block| {
            (
                block.start_address,
                block.ops.last().map(|op| op.opcode),
                block.successors.clone(),
            )
        })
        .collect();
    assert_eq!(
        shape,
        vec![
            (0x1000, Some(PcodeOpcode::CBranch), vec![1, 2]),
            (0x1000, Some(PcodeOpcode::Branch), vec![0]),
            (0x1003, Some(PcodeOpcode::Return), vec![]),
        ],
        "{blocks:#?}"
    );
    assert!(
        blocks
            .iter()
            .enumerate()
            .all(|(idx, block)| block.index as usize == idx),
        "block ids must stay positional"
    );
    // The exit test holds no part of the body; the body holds the store.
    assert!(!blocks[0]
        .ops
        .iter()
        .any(|op| op.opcode == PcodeOpcode::Store));
    assert_eq!(
        blocks[1]
            .ops
            .iter()
            .filter(|op| op.opcode == PcodeOpcode::Store)
            .count(),
        1
    );
}
