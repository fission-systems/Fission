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

#[test]
fn raw_decode_seed_rebuilds_cfg_and_preserves_complete_results_across_languages() {
    for (language, bytes, address) in [
        (
            "x86-64",
            vec![0x48, 0x8b, 0x05, 0x10, 0, 0, 0, 0xc3],
            0x1000,
        ),
        (
            "AARCH64:LE:64:v8A",
            vec![0x20, 0, 0x80, 0x52, 0xc0, 3, 0x5f, 0xd6],
            0x1000,
        ),
        ("ARM8_le", vec![0x4c, 0xf6, 0xcd, 0x41, 0x70, 0x47], 0x1001),
        (
            "MIPS:LE:32:default",
            vec![0x21, 0x10, 0x85, 0x00, 8, 0, 0xe0, 3, 0, 0, 0, 0],
            0x1000,
        ),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
        let address = frontend.normalize_low_bit_code_address(address);
        let contract = DecodeContract::decomp_function(100);
        let memory = DecodeMemoryContext::default();
        let (baseline, mut seed) = frontend
            .lift_raw_pcode_function_capturing_seed(
                &bytes,
                address.address,
                contract,
                &memory,
                address.context_override,
            )
            .unwrap();
        let before = seed.record_count();
        assert!(before > 0);
        // Use the private entry to verify actual consumption, not merely equal fallback.
        let replay = frontend
            .lift_raw_pcode_function_impl(
                &bytes,
                address.address,
                contract,
                &memory,
                address.context_override,
                Some(&mut seed),
                false,
                None,
            )
            .unwrap();
        assert_eq!(replay, baseline, "{language}");
        assert!(seed.record_count() < before);
        // Replaying an exhausted seed is a normal native miss.
        assert_eq!(
            frontend
                .lift_raw_pcode_function_with_seed(
                    &bytes,
                    address.address,
                    contract,
                    &memory,
                    address.context_override,
                    Some(seed)
                )
                .unwrap(),
            baseline
        );
    }
}

#[test]
fn raw_decode_seed_different_memory_context_and_partial_capture_use_native_fallback() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    let bytes = [0xc3, 0x90, 0x31, 0xc0, 0xc3];
    let contract = DecodeContract::decomp_function(100);
    let (_, seed) = frontend
        .lift_raw_pcode_function_capturing_seed(
            &bytes,
            0x1000,
            contract,
            &DecodeMemoryContext::default(),
            None,
        )
        .unwrap();
    let mut memory = DecodeMemoryContext::default();
    memory.additional_decode_entries.push(0x1002);
    let expected = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &bytes, 0x1000, contract, &memory, None,
        )
        .unwrap();
    let actual = frontend
        .lift_raw_pcode_function_with_seed(&bytes, 0x1000, contract, &memory, None, Some(seed))
        .unwrap();
    assert_eq!(actual, expected);
    assert!(actual.reachable_instruction_addresses.contains(&0x1002));
    let (_, seed) = frontend
        .lift_raw_pcode_function_capturing_seed(
            &[0x31, 0xc0, 0xc3],
            0x1000,
            DecodeContract::decomp_function(1),
            &memory,
            None,
        )
        .unwrap();
    assert_eq!(
        frontend
            .lift_raw_pcode_function_with_seed(&bytes, 0x1000, contract, &memory, None, Some(seed))
            .unwrap(),
        expected
    );
    // Invalid bytes still return the original typed native error, with no success archive.
    let invalid = [0x0f];
    let a = frontend
        .lift_raw_pcode_function_with_seed(&invalid, 0x1000, contract, &memory, None, None)
        .unwrap_err();
    let b = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &invalid, 0x1000, contract, &memory, None,
        )
        .unwrap_err();
    assert_eq!(format!("{a:#}"), format!("{b:#}"));
}

/// Bit ranges of a memory operand (`m128[64,64]`, the `[handle:offset+plus]`
/// selector) are loaded like the whole operand: Ghidra `PcodeEmit.dump`
/// treats any offset handle of a dynamic operand as dynamic, and
/// `generatePointerAdd` adds the byte offset to the pointer first.
/// Fission handled only `[handle:offset]`, so these lifts read a unique
/// varnode no op had written (fission-systems/Fission#1062).
#[test]
fn x86_bit_range_of_a_memory_operand_is_loaded() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 frontend");
    let lift = |bytes: &[u8]| {
        let (ops, len) = frontend
            .decode_and_lift_with_len(bytes, 0x100000)
            .unwrap_or_else(|error| panic!("lift {bytes:02x?}: {error:#}"));
        assert_eq!(len as usize, bytes.len());
        ops
    };
    let rsi = |vn: &Varnode| {
        fission_pcode_ir::space::is_register_space_id(vn.space_id) && vn.offset == 0x30
    };
    for bytes in [
        &[0x66, 0x0f, 0x6c, 0x06][..], // punpcklqdq xmm0, xmmword ptr [rsi]
        &[0x66, 0x0f, 0x3a, 0x20, 0x06, 0x05][..], // pinsrb xmm0, byte ptr [rsi], 5
        &[0x66, 0x0f, 0x58, 0x06][..], // addpd xmm0, xmmword ptr [rsi]
    ] {
        let ops = lift(bytes);
        let mut written = std::collections::HashSet::new();
        for op in &ops {
            for vn in &op.inputs {
                if fission_pcode_ir::space::is_unique_space_id(vn.space_id) {
                    assert!(
                        written.contains(&(vn.offset, vn.size)),
                        "{bytes:02x?} reads unique {:#x}:{} before any op writes it: {ops:#?}",
                        vn.offset,
                        vn.size
                    );
                }
            }
            if let Some(out) = &op.output {
                written.insert((out.offset, out.size));
            }
        }
        assert!(
            ops.iter()
                .any(|op| op.opcode == PcodeOpcode::Load && rsi(&op.inputs[1])),
            "{bytes:02x?} never loads [rsi]: {ops:#?}"
        );
    }
    // addpd's high lane, `m128[64,64]`, loads 8 bytes from rsi + 8.
    let ops = lift(&[0x66, 0x0f, 0x58, 0x06]);
    let add = ops
        .iter()
        .position(|op| {
            op.opcode == PcodeOpcode::IntAdd
                && rsi(&op.inputs[0])
                && op.inputs[1].is_constant
                && op.inputs[1].offset == 8
        })
        .unwrap_or_else(|| panic!("no rsi + 8 for the high lane: {ops:#?}"));
    let ea = ops[add].output.clone().expect("INT_ADD output");
    assert!(ops[add + 1..].iter().any(|op| {
        op.opcode == PcodeOpcode::Load
            && op.inputs[1].offset == ea.offset
            && op.inputs[1].space_id == ea.space_id
            && op.output.as_ref().is_some_and(|out| out.size == 8)
    }));
}

/// `attach variables` tables with `_` holes keep their positions: the
/// register a selector names is the one at that index. Dropping the holes
/// moved every later entry down, so `casp w2, w3, w4, w5` lifted as
/// `casp w2, w5, w4, w9` (fission-systems/Fission#1391).
#[test]
fn aarch64_casp_pair_registers_survive_attach_table_holes() {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    for (word, wide, name) in [
        (0x0822_7c24_u32, 4_u32, "casp w2, w3, w4, w5, [x1]"),
        (0x4822_7c24, 8, "casp x2, x3, x4, x5, [x1]"),
    ] {
        let (decoded, ops, len, _) = frontend
            .decode_instruction_and_lift_with_context_override(&word.to_le_bytes(), 0x100000, None)
            .unwrap_or_else(|error| panic!("lift {name}: {error:#}"));
        assert_eq!(len, 4);
        assert_eq!(
            format!("{} {}", decoded.mnemonic, decoded.operands_text),
            name
        );
        let mut registers: Vec<u64> = ops
            .iter()
            .flat_map(|op| op.inputs.iter().chain(op.output.as_ref()))
            .filter(|vn| fission_pcode_ir::space::is_register_space_id(vn.space_id))
            // x0 is at 0x4000, one 8-byte slot per register; x1 is the base.
            .filter(|vn| vn.offset >= 0x4010 && vn.size >= wide.min(4))
            .map(|vn| (vn.offset - 0x4000) / 8)
            .collect();
        registers.sort_unstable();
        registers.dedup();
        assert_eq!(registers, [2, 3, 4, 5], "{name}: {ops:#?}");
    }
}

/// x86-32 `mov r32, crN` attaches `[ CR0 _ CR2 CR3 CR4 _ _ _ ]`: CR2 is
/// selector 2 and CR1 is no register, so that encoding is invalid (#1391).
#[test]
fn x86_32_control_register_holes_keep_positions_and_reject_cr1() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86:LE:32:default").expect("x86-32 frontend");
    let decode = |bytes: &[u8]| {
        frontend.decode_instruction_and_lift_with_context_override(bytes, 0x100000, None)
    };
    for (bytes, text) in [
        ([0x0f, 0x20, 0xd0], "mov EAX, CR2"),
        ([0x0f, 0x22, 0xd8], "mov CR3, EAX"),
    ] {
        let (decoded, _, len, _) =
            decode(&bytes).unwrap_or_else(|error| panic!("lift {bytes:02x?}: {error:#}"));
        assert_eq!(len, 3);
        assert_eq!(
            format!("{} {}", decoded.mnemonic, decoded.operands_text),
            text
        );
    }
    let error = decode(&[0x0f, 0x20, 0xc8]).expect_err("mov eax, cr1 is invalid");
    assert!(
        matches!(
            error.downcast_ref::<crate::runtime::RuntimeSleighError>(),
            Some(crate::runtime::RuntimeSleighError::DecodeNoMatch { .. })
        ),
        "{error:#}"
    );
}

/// `x86:LE:16:Real Mode` and `x86:LE:32:default` are one `x86.sla`; they
/// differ in their `.pspec`, whose `opsize`/`addrsize` start an
/// instruction as 16-bit or 32-bit. Real Mode decoded as 32-bit because
/// the entry's frontend carried only the 32-bit default.
///
/// The expected text is NASM's (`ndisasm -b16` / `-b32`) for the same bytes
/// `8e d8 b8 02 01 cd 21`.
#[test]
fn x86_real_mode_decodes_with_16_bit_operand_and_address_size() {
    let bytes = [0x8e, 0xd8, 0xb8, 0x02, 0x01, 0xcd, 0x21];
    let text_and_len = |language: &str| -> Vec<(String, usize)> {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|error| panic!("{language}: {error:#}"));
        let mut at = 0;
        let mut out = Vec::new();
        while at < bytes.len() {
            let Ok((decoded, _, len, _)) = frontend
                .decode_instruction_and_lift_with_context_override(&bytes[at..], at as u64, None)
            else {
                break;
            };
            out.push((
                format!("{} {}", decoded.mnemonic, decoded.operands_text).to_lowercase(),
                len as usize,
            ));
            at += len as usize;
        }
        out
    };
    let sixteen = vec![
        ("mov ds,ax".to_string(), 2),
        ("mov ax,0x102".to_string(), 3),
        ("int 0x21".to_string(), 2),
    ];
    assert_eq!(text_and_len("x86:LE:16:Real Mode"), sixteen);
    assert_eq!(text_and_len("x86:LE:16:Protected Mode"), sixteen);
    // The 32-bit language of the same entry is unchanged.
    assert_eq!(
        text_and_len("x86:LE:32:default").first(),
        Some(&("mov ds,eax".to_string(), 2))
    );
}
