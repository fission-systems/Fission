//! Dispatches whose table the dispatch block cannot name on its own: a base
//! hoisted out of the loop, and narrow entries that need the guard's bound.
//!
//! The functions are hand-built p-code in Rust-Sleigh's numbering (register
//! space 4, unique 2, RAM 3), shaped like what the lifter emits for the
//! hoisted-switch fixtures in `fission-decompiler/fixtures/`.

use super::*;

const REG: u64 = 4;
const UNIQ: u64 = 2;
const ENTRY: u64 = 0x1000;
const FUNCTION_LEN: usize = 0x100;
const TABLE: u64 = 0x2000;

fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn konst(value: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 0,
        offset: value,
        size,
        is_constant: true,
        constant_val: value as i64,
    }
}

fn ram(address: u64) -> Varnode {
    vn(3, address, 8)
}

fn op(address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn block(index: u32, start_address: u64, ops: Vec<PcodeOp>) -> PcodeBasicBlock {
    PcodeBasicBlock {
        index,
        start_address,
        successors: Vec::new(),
        ops,
    }
}

fn memory(table: &[u8]) -> DecodeMemoryContext {
    DecodeMemoryContext {
        readonly_windows: vec![(TABLE, std::sync::Arc::from(table.to_vec()))],
        ..DecodeMemoryContext::default()
    }
}

fn resolve(function: &PcodeFunction, table: &[u8]) -> BTreeMap<u64, ResolvedDispatch> {
    resolve_indirect_branch_dispatches(function, ENTRY, &[0u8; FUNCTION_LEN], &memory(table), true)
}

#[test]
fn an_absolute_table_target_clears_the_arm_thumb_mode_bit() {
    let index = vn(REG, 0x1000, 4);
    let scaled_index = vn(UNIQ, 0x100, 4);
    let table_address = vn(UNIQ, 0x104, 4);
    let loaded_target = vn(UNIQ, 0x108, 4);
    let branch_target = vn(UNIQ, 0x10c, 4);
    let function = PcodeFunction {
        blocks: vec![block(
            0,
            ENTRY,
            vec![
                op(
                    ENTRY,
                    PcodeOpcode::IntMult,
                    Some(scaled_index.clone()),
                    vec![index, konst(4, 4)],
                ),
                op(
                    ENTRY + 1,
                    PcodeOpcode::IntAdd,
                    Some(table_address.clone()),
                    vec![konst(TABLE, 4), scaled_index],
                ),
                op(
                    ENTRY + 2,
                    PcodeOpcode::Load,
                    Some(loaded_target.clone()),
                    vec![konst(3, 8), table_address],
                ),
                op(
                    ENTRY + 3,
                    PcodeOpcode::IntAnd,
                    Some(branch_target.clone()),
                    vec![loaded_target, konst(0xffff_fffe, 4)],
                ),
                op(ENTRY + 4, PcodeOpcode::BranchInd, None, vec![branch_target]),
            ],
        )],
    };
    let table = [0x1041_u32.to_le_bytes(), 0x1049_u32.to_le_bytes()].concat();

    let resolved = resolve(&function, &table);

    assert_eq!(
        resolved
            .get(&(ENTRY + 4))
            .map(|dispatch| dispatch.targets.as_slice()),
        Some([0x1040, 0x1048].as_slice())
    );
}

/// Where the inline table sits: inside the function's own bytes, outside
/// every read-only window.
const INLINE_TABLE: u64 = ENTRY + 0x80;

/// `table[index]` read as a 4-byte absolute target from `INLINE_TABLE`, with
/// one-op blocks at each address in `instructions` so the resolver knows the
/// decoded instruction starts.
fn inline_table_dispatch(instructions: &[u64]) -> PcodeFunction {
    let index = vn(REG, 0x1000, 4);
    let scaled_index = vn(UNIQ, 0x100, 4);
    let table_address = vn(UNIQ, 0x104, 4);
    let branch_target = vn(UNIQ, 0x108, 4);
    let mut blocks = vec![block(
        0,
        ENTRY,
        vec![
            op(
                ENTRY,
                PcodeOpcode::IntMult,
                Some(scaled_index.clone()),
                vec![index, konst(4, 4)],
            ),
            op(
                ENTRY + 1,
                PcodeOpcode::IntAdd,
                Some(table_address.clone()),
                vec![konst(INLINE_TABLE, 4), scaled_index],
            ),
            op(
                ENTRY + 2,
                PcodeOpcode::Load,
                Some(branch_target.clone()),
                vec![konst(3, 8), table_address],
            ),
            op(ENTRY + 3, PcodeOpcode::BranchInd, None, vec![branch_target]),
        ],
    )];
    for (index, &address) in instructions.iter().enumerate() {
        blocks.push(block(
            u32::try_from(index + 1).unwrap(),
            address,
            vec![op(address, PcodeOpcode::Return, None, vec![vn(REG, 0, 4)])],
        ));
    }
    PcodeFunction { blocks }
}

/// Function bytes with little-endian 4-byte `entries` written at
/// `INLINE_TABLE`.
fn function_bytes_with_inline_table(entries: &[u32]) -> Vec<u8> {
    let mut bytes = vec![0u8; FUNCTION_LEN];
    let start = usize::try_from(INLINE_TABLE - ENTRY).unwrap();
    for (ordinal, entry) in entries.iter().enumerate() {
        let at = start + ordinal * 4;
        bytes[at..at + 4].copy_from_slice(&entry.to_le_bytes());
    }
    bytes
}

fn resolve_inline(function: &PcodeFunction, bytes: &[u8]) -> Option<Vec<u64>> {
    resolve_indirect_branch_dispatches(
        function,
        ENTRY,
        bytes,
        &DecodeMemoryContext::default(),
        true,
    )
    .get(&(ENTRY + 3))
    .map(|dispatch| dispatch.targets.clone())
}

/// A table in the function's bytes is read when it ends exactly where
/// decoded instructions resume and every entry is an instruction start.
#[test]
fn an_inline_table_that_ends_at_an_instruction_is_read() {
    let function = inline_table_dispatch(&[0x1040, 0x1048, INLINE_TABLE + 8]);
    let bytes = function_bytes_with_inline_table(&[0x1040, 0x1048]);

    assert_eq!(
        resolve_inline(&function, &bytes),
        Some(vec![0x1040, 0x1048])
    );
}

/// Entries that run to the end of the function without meeting a decoded
/// instruction are not proven to be a table.
#[test]
fn an_inline_table_that_runs_off_the_function_is_not_read() {
    let function = inline_table_dispatch(&[0x1040, 0x1048]);
    let slots = (FUNCTION_LEN - usize::try_from(INLINE_TABLE - ENTRY).unwrap()) / 4;
    let entries: Vec<u32> = (0..slots)
        .map(|ordinal| if ordinal % 2 == 0 { 0x1040 } else { 0x1048 })
        .collect();
    let bytes = function_bytes_with_inline_table(&entries);

    assert_eq!(resolve_inline(&function, &bytes), None);
}

/// An entry that lands inside an instruction, not on its start, means the
/// bytes are not a table: the whole read is refused, not truncated to the
/// entries before it.
#[test]
fn an_inline_entry_that_is_not_an_instruction_start_refuses_the_table() {
    let function = inline_table_dispatch(&[0x1040, 0x1048, 0x1050, INLINE_TABLE + 12]);
    let bytes = function_bytes_with_inline_table(&[0x1040, 0x1048, 0x1044]);

    assert_eq!(resolve_inline(&function, &bytes), None);
}

/// With a dominating range check, an inline table admits targets that are not
/// yet decoded (their case bodies are discovered by this dispatch), while
/// still rejecting any target pointing back into the table itself.
#[test]
fn a_range_checked_inline_table_admits_undecoded_targets_and_rejects_self_target() {
    let at = ENTRY + 0x10;
    let make_guarded = || {
        let index = vn(REG, 0x1000, 4);
        let out_of_range = vn(UNIQ, 0x10, 1);
        let scaled_index = vn(UNIQ, 0x100, 4);
        let table_address = vn(UNIQ, 0x104, 4);
        let branch_target = vn(UNIQ, 0x108, 4);
        PcodeFunction {
            blocks: vec![
                block(
                    0,
                    ENTRY,
                    vec![
                        op(
                            ENTRY,
                            PcodeOpcode::IntLess,
                            Some(out_of_range.clone()),
                            vec![konst(1, 4), index.clone()],
                        ),
                        op(
                            ENTRY + 4,
                            PcodeOpcode::CBranch,
                            None,
                            vec![ram(ENTRY + 0x70), out_of_range],
                        ),
                    ],
                ),
                block(
                    1,
                    at,
                    vec![
                        op(
                            at,
                            PcodeOpcode::IntMult,
                            Some(scaled_index.clone()),
                            vec![index, konst(4, 4)],
                        ),
                        op(
                            at + 1,
                            PcodeOpcode::IntAdd,
                            Some(table_address.clone()),
                            vec![konst(INLINE_TABLE, 4), scaled_index],
                        ),
                        op(
                            at + 2,
                            PcodeOpcode::Load,
                            Some(branch_target.clone()),
                            vec![konst(3, 8), table_address],
                        ),
                        op(at + 3, PcodeOpcode::BranchInd, None, vec![branch_target]),
                    ],
                ),
                block(
                    2,
                    ENTRY + 0x70,
                    vec![op(
                        ENTRY + 0x70,
                        PcodeOpcode::Return,
                        None,
                        vec![vn(REG, 0, 4)],
                    )],
                ),
            ],
        }
    };
    let resolve_guarded = |bytes: &[u8]| {
        resolve_indirect_branch_dispatches(
            &make_guarded(),
            ENTRY,
            bytes,
            &DecodeMemoryContext::default(),
            true,
        )
        .get(&(at + 3))
        .map(|dispatch| dispatch.targets.clone())
    };

    // 0x1040 and 0x1048 are not decoded instruction starts: only the guard
    // proves the two entries.
    let bytes = function_bytes_with_inline_table(&[0x1040, 0x1048]);
    assert_eq!(resolve_guarded(&bytes), Some(vec![0x1040, 0x1048]));

    // An entry pointing back into the table itself is never a case body.
    let bad = function_bytes_with_inline_table(&[0x1040, INLINE_TABLE as u32]);
    assert_eq!(resolve_guarded(&bad), None);
}

// AArch64 registers, at their SLEIGH offsets.
fn x0() -> Varnode {
    vn(REG, 0x4000, 8)
}
fn x1() -> Varnode {
    vn(REG, 0x4008, 8)
}
fn w1() -> Varnode {
    vn(REG, 0x4008, 4)
}
fn x2() -> Varnode {
    vn(REG, 0x4010, 8)
}
fn w2() -> Varnode {
    vn(REG, 0x4010, 4)
}

/// The dispatch half of
///
/// ```text
/// adrp x2, TABLE ; add x2, x2, :lo12:TABLE
/// ldrb w2, [x2, w1, uxtw]
/// adr  x1, BASE
/// add  x2, x1, w2, sxtb #2
/// br   x2
/// ```
///
/// as SLEIGH lifts it: the loaded byte is zero-extended into `x2`, and
/// `sxtb` reads it back through the low four bytes and then the low byte.
fn byte_table_dispatch(at: u64, base: u64) -> Vec<PcodeOp> {
    let index = vn(UNIQ, 0x100, 8);
    let addr = vn(UNIQ, 0x200, 8);
    let entry = vn(UNIQ, 0x300, 1);
    let low_word = vn(UNIQ, 0x400, 4);
    let low_byte = vn(UNIQ, 0x400, 1);
    let scaled = vn(UNIQ, 0x500, 8);
    vec![
        op(at, PcodeOpcode::Copy, Some(x2()), vec![konst(TABLE, 8)]),
        op(at, PcodeOpcode::IntZExt, Some(index.clone()), vec![w1()]),
        op(
            at,
            PcodeOpcode::IntAdd,
            Some(addr.clone()),
            vec![x2(), index],
        ),
        op(
            at,
            PcodeOpcode::Load,
            Some(entry.clone()),
            vec![konst(3, 8), addr],
        ),
        op(at, PcodeOpcode::IntZExt, Some(x2()), vec![entry]),
        op(at, PcodeOpcode::Copy, Some(x1()), vec![konst(base, 8)]),
        op(at, PcodeOpcode::Copy, Some(low_word), vec![w2()]),
        op(
            at,
            PcodeOpcode::IntSExt,
            Some(scaled.clone()),
            vec![low_byte],
        ),
        op(
            at,
            PcodeOpcode::IntLeft,
            Some(scaled.clone()),
            vec![scaled.clone(), konst(2, 8)],
        ),
        op(at, PcodeOpcode::IntAdd, Some(x0()), vec![x1(), scaled]),
        op(at, PcodeOpcode::BranchInd, None, vec![x0()]),
    ]
}

/// `if (w1 > 3) goto default; dispatch(w1)`: the guard ends in a branch to
/// the default whose condition `condition` computes from `w1`, and falls
/// through to the dispatch.
fn guarded_byte_table(condition: PcodeOpcode) -> PcodeFunction {
    let out_of_range = vn(UNIQ, 0x10, 1);
    PcodeFunction {
        blocks: vec![
            block(
                0,
                ENTRY,
                vec![
                    op(
                        ENTRY,
                        condition,
                        Some(out_of_range.clone()),
                        vec![konst(3, 4), w1()],
                    ),
                    op(
                        ENTRY + 4,
                        PcodeOpcode::CBranch,
                        None,
                        vec![ram(ENTRY + 0x80), out_of_range],
                    ),
                ],
            ),
            block(
                1,
                ENTRY + 0x10,
                byte_table_dispatch(ENTRY + 0x10, ENTRY + 0x20),
            ),
            block(
                2,
                ENTRY + 0x80,
                vec![op(ENTRY + 0x80, PcodeOpcode::Return, None, vec![x0()])],
            ),
        ],
    }
}

/// Entries `0, 1, -2, 2`, then bytes that would also land in the function
/// if the table were read past its bound.
const BYTE_TABLE: [u8; 8] = [0, 1, 0xfe, 2, 3, 4, 5, 6];

#[test]
fn a_byte_table_is_read_for_exactly_the_cases_its_guard_proves() {
    let found = resolve(&guarded_byte_table(PcodeOpcode::IntLess), &BYTE_TABLE);
    let dispatch = found.get(&(ENTRY + 0x10)).expect("the dispatch resolves");
    assert_eq!(
        dispatch.targets,
        vec![ENTRY + 0x20, ENTRY + 0x24, ENTRY + 0x18, ENTRY + 0x28],
        "four cases, each entry sign-extended (sxtb) and scaled by four"
    );
    assert!(dispatch.depends_on_cfg, "the bound came from another block");
}

/// A signed compare lets every "negative" index through, so it bounds
/// nothing: reading four entries would invent a table the code does not have.
#[test]
fn a_signed_guard_proves_no_bound() {
    let found = resolve(&guarded_byte_table(PcodeOpcode::IntSLess), &BYTE_TABLE);
    assert!(found.is_empty(), "no bound, no byte table: {found:?}");
}

/// With no range check at all a byte table has no end.
#[test]
fn a_byte_table_without_a_guard_is_not_read() {
    let function = PcodeFunction {
        blocks: vec![block(
            0,
            ENTRY + 0x10,
            byte_table_dispatch(ENTRY + 0x10, ENTRY + 0x20),
        )],
    };
    assert!(resolve(&function, &BYTE_TABLE).is_empty());
}

/// `sxtb` reads the entry back through `w2`'s low bytes. Which bytes those are
/// depends on the byte order, so the block-local evaluation, which does not
/// know it, must not see an entry there at all.
#[test]
fn a_low_part_read_keeps_the_entry_only_with_a_byte_order() {
    let ops = byte_table_dispatch(ENTRY, ENTRY + 0x20);
    let known = dispatch_at_branch_with(&ops, Some(true), &|_| None).expect("ends in BranchInd");
    assert_eq!(known.table, Some(TABLE));
    assert_eq!(known.entry_width, Some(1));
    assert_eq!(known.entry_signed, Some(true), "the last widening is sxtb");
    assert_eq!(known.entry_scale, Some(4));
    assert_eq!(known.added_const, Some(ENTRY + 0x20));

    let blind = dispatch_at_branch(&ops).expect("ends in BranchInd");
    assert_eq!(blind.entry_width, None, "no byte order, no partial read");
}

/// A read sees the last write to any of its bytes. A loaded entry in `x2`
/// whose low half is then overwritten is no longer the entry.
#[test]
fn a_partially_overwritten_entry_is_not_read_back() {
    let index = vn(UNIQ, 0x100, 8);
    let entry = vn(UNIQ, 0x300, 4);
    let ops = vec![
        op(
            ENTRY,
            PcodeOpcode::IntMult,
            Some(index.clone()),
            vec![x1(), konst(4, 8)],
        ),
        op(
            ENTRY,
            PcodeOpcode::IntAdd,
            Some(index.clone()),
            vec![index.clone(), konst(TABLE, 8)],
        ),
        op(
            ENTRY,
            PcodeOpcode::Load,
            Some(entry.clone()),
            vec![konst(3, 8), index],
        ),
        op(ENTRY, PcodeOpcode::IntSExt, Some(x2()), vec![entry]),
        op(ENTRY, PcodeOpcode::Copy, Some(w2()), vec![w1()]),
        op(ENTRY, PcodeOpcode::BranchInd, None, vec![x2()]),
    ];
    let value = dispatch_at_branch_with(&ops, Some(true), &|_| None).expect("ends in BranchInd");
    assert_eq!(value.table, None, "x2's low half now holds w1: {value:?}");
}

// x86-64 registers, at their SLEIGH offsets.
fn rax() -> Varnode {
    vn(REG, 0x0, 8)
}
fn rdx() -> Varnode {
    vn(REG, 0x10, 8)
}
fn edx() -> Varnode {
    vn(REG, 0x10, 4)
}
fn r13() -> Varnode {
    vn(REG, 0xa8, 8)
}

/// ```text
///         lea  r13, [rip+TABLE]      ; entry block, before the loop
/// loop:   cmp  edx, 2 ; ja done
///         movsxd rax, [r13 + rdx*4]
///         add  rax, r13
///         jmp  rax
/// case:   ... ; jmp loop
/// ```
///
/// `case_clobbers_base` makes the case body rewrite r13 before it loops back.
fn hoisted_displacement_table(case_clobbers_base: bool) -> PcodeFunction {
    let out_of_range = vn(UNIQ, 0x10, 1);
    let scaled = vn(UNIQ, 0x100, 8);
    let addr = vn(UNIQ, 0x200, 8);
    let entry = vn(UNIQ, 0x300, 4);
    let index = vn(UNIQ, 0x400, 8);
    let mut case_ops = Vec::new();
    if case_clobbers_base {
        case_ops.push(op(
            ENTRY + 0x40,
            PcodeOpcode::Copy,
            Some(r13()),
            vec![konst(0x3000, 8)],
        ));
    }
    case_ops.push(op(
        ENTRY + 0x44,
        PcodeOpcode::Branch,
        None,
        vec![ram(ENTRY + 0x10)],
    ));
    let mut function = PcodeFunction {
        blocks: vec![
            block(
                0,
                ENTRY,
                vec![op(
                    ENTRY,
                    PcodeOpcode::Copy,
                    Some(r13()),
                    vec![konst(TABLE, 8)],
                )],
            ),
            block(
                1,
                ENTRY + 0x10,
                vec![
                    op(
                        ENTRY + 0x10,
                        PcodeOpcode::IntLess,
                        Some(out_of_range.clone()),
                        vec![konst(2, 4), edx()],
                    ),
                    op(
                        ENTRY + 0x14,
                        PcodeOpcode::CBranch,
                        None,
                        vec![ram(ENTRY + 0x80), out_of_range],
                    ),
                ],
            ),
            block(
                2,
                ENTRY + 0x18,
                vec![
                    op(
                        ENTRY + 0x18,
                        PcodeOpcode::IntZExt,
                        Some(index.clone()),
                        vec![edx()],
                    ),
                    op(
                        ENTRY + 0x18,
                        PcodeOpcode::IntMult,
                        Some(scaled.clone()),
                        vec![index, konst(4, 8)],
                    ),
                    op(
                        ENTRY + 0x18,
                        PcodeOpcode::IntAdd,
                        Some(addr.clone()),
                        vec![r13(), scaled],
                    ),
                    op(
                        ENTRY + 0x18,
                        PcodeOpcode::Load,
                        Some(entry.clone()),
                        vec![konst(3, 8), addr],
                    ),
                    op(ENTRY + 0x18, PcodeOpcode::IntSExt, Some(rax()), vec![entry]),
                    op(
                        ENTRY + 0x1c,
                        PcodeOpcode::IntAdd,
                        Some(rax()),
                        vec![rax(), r13()],
                    ),
                    op(ENTRY + 0x1f, PcodeOpcode::BranchInd, None, vec![rax()]),
                ],
            ),
            block(3, ENTRY + 0x40, case_ops),
            block(
                4,
                ENTRY + 0x80,
                vec![op(ENTRY + 0x80, PcodeOpcode::Return, None, vec![rax()])],
            ),
        ],
    };
    // The edge the decode loop attaches once the table is known: without it
    // the case body is unreachable and nothing it writes reaches the loop.
    function.blocks[2].successors = vec![3];
    function
}

/// Displacements from TABLE to three case bodies, then one out of the
/// function, which is where a 4-byte table ends.
fn displacement_table() -> Vec<u8> {
    let mut bytes = Vec::new();
    for target in [ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50, 0x9000] {
        bytes.extend_from_slice(&((target as i64 - TABLE as i64) as i32).to_le_bytes());
    }
    bytes
}

#[test]
fn a_table_base_hoisted_out_of_the_loop_is_read_through_its_entry_constant() {
    let function = hoisted_displacement_table(false);
    let dispatch_block = &function.blocks[2].ops;
    assert_eq!(
        dispatch_at_branch(dispatch_block).and_then(|value| value.table),
        None,
        "on its own the dispatch block only sees r13, not the table"
    );
    let found = resolve(&function, &displacement_table());
    let dispatch = found.get(&(ENTRY + 0x1f)).expect("the dispatch resolves");
    assert_eq!(
        dispatch.targets,
        vec![ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50]
    );
    assert!(dispatch.depends_on_cfg);
}

/// The guard admits three cases, and the next table starts right after the
/// third: its entries, read against this table's base, still land in the
/// function. Reading on would list targets the dispatch cannot reach, whether
/// the dispatch block names the base itself or it was hoisted out of the loop.
///
/// The check compares a 4-byte index, or only its low byte (`cmp al, 2`),
/// whose 256 values the bound search must not mistake for a wider range.
#[test]
fn a_displacement_table_is_read_no_further_than_its_guard_proves() {
    let mut table = displacement_table();
    table.truncate(3 * 4);
    for target in [ENTRY + 0x22, ENTRY + 0x66] {
        table.extend_from_slice(&((target as i64 - TABLE as i64) as i32).to_le_bytes());
    }

    for (width, hoisted) in [(4, true), (1, true), (4, false), (1, false)] {
        let mut function = hoisted_displacement_table(false);
        let index = vn(REG, edx().offset, width);
        function.blocks[1].ops[0].inputs = vec![konst(2, width), index.clone()];
        function.blocks[2].ops[0].inputs = vec![index];
        if !hoisted {
            let mut base = function.blocks[0].ops[0].clone();
            base.address = ENTRY + 0x18;
            function.blocks[2].ops.insert(0, base);
        }

        let found = resolve(&function, &table);

        let dispatch = found.get(&(ENTRY + 0x1f)).expect("the dispatch resolves");
        assert_eq!(
            dispatch.targets,
            vec![ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50],
            "a {width}-byte compare, base hoisted: {hoisted}"
        );
        assert_eq!(dispatch.depends_on_cfg, hoisted);
    }
}

/// The range check bounds the value it compares, not every number computed
/// from it. Here the dispatch looks the index up in a byte map first, or
/// doubles it: three checked values then reach a fourth entry, and ending the
/// table after three would drop it.
#[test]
fn a_range_check_does_not_end_a_table_indexed_by_something_else() {
    let mut table = displacement_table();
    table.truncate(3 * 4);
    for target in [ENTRY + 0x60, 0x9000] {
        table.extend_from_slice(&((target as i64 - TABLE as i64) as i32).to_le_bytes());
    }
    let mapped = vn(UNIQ, 0x500, 1);
    let address = vn(UNIQ, 0x600, 8);
    let wide = vn(UNIQ, 0x700, 8);
    let looked_up = vec![
        op(
            ENTRY + 0x18,
            PcodeOpcode::IntZExt,
            Some(wide.clone()),
            vec![edx()],
        ),
        op(
            ENTRY + 0x18,
            PcodeOpcode::IntAdd,
            Some(address.clone()),
            vec![konst(0x3000, 8), wide.clone()],
        ),
        op(
            ENTRY + 0x18,
            PcodeOpcode::Load,
            Some(mapped.clone()),
            vec![konst(3, 8), address],
        ),
        op(
            ENTRY + 0x18,
            PcodeOpcode::IntZExt,
            Some(vn(UNIQ, 0x400, 8)),
            vec![mapped],
        ),
    ];
    let doubled = vec![
        op(
            ENTRY + 0x18,
            PcodeOpcode::IntZExt,
            Some(wide.clone()),
            vec![edx()],
        ),
        op(
            ENTRY + 0x18,
            PcodeOpcode::IntAdd,
            Some(vn(UNIQ, 0x400, 8)),
            vec![wide.clone(), wide],
        ),
    ];

    for (index_ops, hoisted) in [(&looked_up, true), (&looked_up, false), (&doubled, true)] {
        let mut function = hoisted_displacement_table(false);
        function.blocks[2].ops.splice(0..1, index_ops.clone());
        if !hoisted {
            let mut base = function.blocks[0].ops[0].clone();
            base.address = ENTRY + 0x18;
            function.blocks[2].ops.insert(0, base);
        }

        let found = resolve(&function, &table);

        let dispatch = found.get(&(ENTRY + 0x1f)).expect("the dispatch resolves");
        assert_eq!(
            dispatch.targets,
            vec![ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50, ENTRY + 0x60],
            "base hoisted: {hoisted}"
        );
    }
}

/// A case body that rewrites the base before looping back leaves no constant
/// at the dispatch, and nothing is read.
#[test]
fn a_base_some_path_rewrites_is_not_a_constant() {
    let found = resolve(&hoisted_displacement_table(true), &displacement_table());
    assert!(found.is_empty(), "r13 differs around the loop: {found:?}");
}

/// `movzx eax, byte [rdi+0x28]; jmp [TABLE + rax*8]`: the scaled value was
/// loaded, but it is the index of an absolute table, not a narrow entry. Read
/// as an entry it lost its stride, and 346 `gcc-O2` functions lost a switch
/// the block-local reader had always found.
#[test]
fn a_loaded_index_scaled_into_a_table_address_keeps_its_stride() {
    let field = vn(UNIQ, 0x8e00, 8);
    let byte = vn(UNIQ, 0x23a00, 1);
    let scaled = vn(UNIQ, 0x9500, 8);
    let addr = vn(UNIQ, 0x9700, 8);
    let target = vn(UNIQ, 0x23d00, 8);
    let ops = vec![
        op(
            ENTRY,
            PcodeOpcode::IntAdd,
            Some(field.clone()),
            vec![vn(REG, 0x80, 8), konst(0x28, 8)],
        ),
        op(
            ENTRY,
            PcodeOpcode::Load,
            Some(byte.clone()),
            vec![konst(3, 8), field],
        ),
        op(ENTRY, PcodeOpcode::IntZExt, Some(vn(REG, 0, 4)), vec![byte]),
        op(
            ENTRY,
            PcodeOpcode::IntZExt,
            Some(rax()),
            vec![vn(REG, 0, 4)],
        ),
        op(
            ENTRY + 5,
            PcodeOpcode::IntMult,
            Some(scaled.clone()),
            vec![rax(), konst(8, 8)],
        ),
        op(
            ENTRY + 5,
            PcodeOpcode::IntAdd,
            Some(addr.clone()),
            vec![konst(TABLE, 8), scaled],
        ),
        op(
            ENTRY + 5,
            PcodeOpcode::Load,
            Some(target.clone()),
            vec![konst(3, 8), addr],
        ),
        op(ENTRY + 5, PcodeOpcode::BranchInd, None, vec![target]),
    ];
    let value = dispatch_at_branch(&ops).expect("ends in BranchInd");
    assert_eq!(value.table, Some(TABLE));
    assert_eq!(value.table_scale, Some(8), "the index stride: {value:?}");
}

/// `x0 += x5 & 0xf0` just before the branch. The reader does not model `and`,
/// and an amount it cannot name is not zero: reading the table anyway would
/// hand the decoder four targets the code never jumps to.
#[test]
fn an_addend_the_reader_cannot_model_is_not_zero() {
    let mut function = guarded_byte_table(PcodeOpcode::IntLess);
    let masked = vn(UNIQ, 0x600, 8);
    let dispatch = &mut function.blocks[1].ops;
    let branch = dispatch.pop().expect("the dispatch ends in BranchInd");
    dispatch.push(op(
        branch.address,
        PcodeOpcode::IntAnd,
        Some(masked.clone()),
        vec![vn(REG, 0x4028, 8), konst(0xf0, 8)],
    ));
    dispatch.push(op(
        branch.address,
        PcodeOpcode::IntAdd,
        Some(x0()),
        vec![x0(), masked],
    ));
    dispatch.push(branch);
    let found = resolve(&function, &BYTE_TABLE);
    assert!(found.is_empty(), "the target is unknown: {found:?}");
}

/// `movsxd rax,[TABLE + rdx*4]; add rax, TABLE; add rax, rcx; jmp rax`, all
/// in one block: the block-local reader, too, must not drop the unknown `rcx`.
fn local_displacement_dispatch(extra_addend: bool) -> PcodeFunction {
    let scaled = vn(UNIQ, 0x100, 8);
    let addr = vn(UNIQ, 0x200, 8);
    let entry = vn(UNIQ, 0x300, 4);
    let mut ops = vec![
        op(
            ENTRY,
            PcodeOpcode::IntMult,
            Some(scaled.clone()),
            vec![rdx(), konst(4, 8)],
        ),
        op(
            ENTRY,
            PcodeOpcode::IntAdd,
            Some(addr.clone()),
            vec![konst(TABLE, 8), scaled],
        ),
        op(
            ENTRY,
            PcodeOpcode::Load,
            Some(entry.clone()),
            vec![konst(3, 8), addr],
        ),
        op(ENTRY, PcodeOpcode::IntSExt, Some(rax()), vec![entry]),
        op(
            ENTRY + 4,
            PcodeOpcode::IntAdd,
            Some(rax()),
            vec![rax(), konst(TABLE, 8)],
        ),
    ];
    if extra_addend {
        ops.push(op(
            ENTRY + 8,
            PcodeOpcode::IntAdd,
            Some(rax()),
            vec![rax(), vn(REG, 0x8, 8)],
        ));
    }
    ops.push(op(ENTRY + 0xc, PcodeOpcode::BranchInd, None, vec![rax()]));
    PcodeFunction {
        blocks: vec![block(0, ENTRY, ops)],
    }
}

#[test]
fn an_unknown_register_added_to_a_loaded_entry_leaves_the_target_unknown() {
    let control = resolve(&local_displacement_dispatch(false), &displacement_table());
    assert_eq!(
        control.get(&(ENTRY + 0xc)).map(|d| d.targets.clone()),
        Some(vec![ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50]),
        "without the extra addend the table reads"
    );
    let found = resolve(&local_displacement_dispatch(true), &displacement_table());
    assert!(found.is_empty(), "rcx is unknown: {found:?}");
}

/// Confirm `found` on `function` (wired with every found edge) and then give
/// the dispatch the union wiring the CFG builder gives every `BranchInd`,
/// minus what [`detach_indirect_edges`] takes away.
fn confirm_and_rewire(
    function: &mut PcodeFunction,
    found: &BTreeMap<u64, ResolvedDispatch>,
) -> (BTreeMap<u64, Vec<u64>>, std::collections::BTreeSet<u64>) {
    let mut edges: BTreeMap<u64, Vec<u64>> = found
        .iter()
        .map(|(source, dispatch)| (*source, dispatch.targets.clone()))
        .collect();
    let dependent = found
        .iter()
        .filter(|(_, dispatch)| dispatch.depends_on_cfg)
        .map(|(source, _)| *source)
        .collect();
    let dropped = confirm_cfg_dependent_dispatches(
        Some(function),
        &mut edges,
        &dependent,
        ENTRY,
        &[0u8; FUNCTION_LEN],
        &memory(&displacement_table()),
        true,
    );
    function.blocks[2].successors = vec![3];
    attach_inferred_indirect_edges(function, &edges);
    detach_indirect_edges(function, &dropped);
    (edges, dropped)
}

/// During the decode loop the dispatch has no edges yet, so the case body
/// that rewrites the base is unreachable and the base looks constant. Wired,
/// the case body loops back with another base: the table is refuted, and the
/// dispatch must end up with no successors at all -- not the union of decode
/// entries the CFG builder hands every `BranchInd`.
#[test]
fn a_dispatch_the_complete_cfg_refutes_loses_its_edges() {
    let mut function = hoisted_displacement_table(true);
    function.blocks[2].successors.clear();
    let found = resolve(&function, &displacement_table());
    assert!(
        found.get(&(ENTRY + 0x1f)).is_some_and(|d| d.depends_on_cfg),
        "on the partial CFG r13 still looks like the table: {found:?}"
    );
    let (edges, dropped) = confirm_and_rewire(&mut function, &found);
    assert_eq!(dropped, [ENTRY + 0x1f].into_iter().collect());
    assert!(edges.is_empty(), "{edges:?}");
    assert!(
        function.blocks[2].successors.is_empty(),
        "a refuted dispatch keeps no successor: {:?}",
        function.blocks[2].successors
    );
}

/// The control: when the case body leaves the base alone the complete CFG
/// agrees, and the dispatch keeps its case.
#[test]
fn a_dispatch_the_complete_cfg_confirms_keeps_its_edges() {
    let mut function = hoisted_displacement_table(false);
    function.blocks[2].successors.clear();
    let found = resolve(&function, &displacement_table());
    let (edges, dropped) = confirm_and_rewire(&mut function, &found);
    assert!(dropped.is_empty());
    assert_eq!(
        edges.get(&(ENTRY + 0x1f)),
        Some(&vec![ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50])
    );
    assert_eq!(function.blocks[2].successors, vec![3]);
}

/// The hoisted table plus a second `BranchInd` at ENTRY+0x90 that reads an
/// unknown register. The CFG builder wires a `BranchInd` it knows nothing
/// about to the union of every indirect target in the function -- here the
/// table's case body -- so its successor list is not empty.
fn hoisted_table_and_another_branch() -> PcodeFunction {
    let mut function = hoisted_displacement_table(false);
    function.blocks[2].successors.clear();
    let mut other = block(
        5,
        ENTRY + 0x90,
        vec![op(ENTRY + 0x90, PcodeOpcode::BranchInd, None, vec![rdx()])],
    );
    other.successors = vec![3];
    function.blocks.push(other);
    function
}

/// A second dispatch whose targets were never resolved is a path the CFG does
/// not show, whatever successors the CFG builder gave it: its real targets
/// could rewrite the base and jump back to the loop. With one in the function
/// the hoisted table is not confirmed.
#[test]
fn an_unresolved_indirect_branch_elsewhere_refutes_entry_constants() {
    let mut function = hoisted_table_and_another_branch();
    let found = resolve(&function, &displacement_table());
    assert!(
        found.get(&(ENTRY + 0x1f)).is_some_and(|d| d.depends_on_cfg),
        "{found:?}"
    );
    assert!(!found.contains_key(&(ENTRY + 0x90)), "{found:?}");
    let (edges, dropped) = confirm_and_rewire(&mut function, &found);
    assert_eq!(dropped, [ENTRY + 0x1f].into_iter().collect());
    assert!(edges.is_empty(), "{edges:?}");
}

/// The control: the same two branches, the second one resolved (its own
/// targets known, read from its block alone). Every path is then on the CFG
/// and the hoisted table holds.
#[test]
fn a_resolved_indirect_branch_elsewhere_leaves_entry_constants_standing() {
    let mut function = hoisted_table_and_another_branch();
    let mut found = resolve(&function, &displacement_table());
    found.insert(
        ENTRY + 0x90,
        ResolvedDispatch {
            targets: vec![ENTRY + 0x40],
            depends_on_cfg: false,
        },
    );
    let (edges, dropped) = confirm_and_rewire(&mut function, &found);
    assert!(dropped.is_empty(), "{dropped:?}");
    assert_eq!(
        edges.get(&(ENTRY + 0x1f)),
        Some(&vec![ENTRY + 0x40, ENTRY + 0x48, ENTRY + 0x50])
    );
}

/// Two dispatches read with facts from the rest of the CFG, and the complete
/// CFG refutes one. Its targets are then unknown -- an unresolved branch -- and
/// the other was confirmed on a CFG that had the wrong edges for it, so both
/// lose their edges.
#[test]
fn one_refuted_dispatch_takes_every_cfg_dependent_one_with_it() {
    let mut function = hoisted_table_and_another_branch();
    let mut found = resolve(&function, &displacement_table());
    // Targets the complete CFG cannot reproduce: the branch reads rdx, which
    // nothing on any path defines.
    found.insert(
        ENTRY + 0x90,
        ResolvedDispatch {
            targets: vec![ENTRY + 0x80],
            depends_on_cfg: true,
        },
    );
    let (edges, dropped) = confirm_and_rewire(&mut function, &found);
    assert_eq!(dropped, [ENTRY + 0x1f, ENTRY + 0x90].into_iter().collect());
    assert!(edges.is_empty(), "{edges:?}");
}
