//! A cmov whose skip branch sits inside its block: the register that reaches
//! the join is the guarded write on one edge and the earlier value on the other.
//!
//! Fixture (x86-64, `rax` selected, `rdi` the input):
//! `b0: rax = 18; jz rdi == 0 -> b2`, `b1: rax = rdi + 28; jnz rdi == 1 -> b2;
//! rax = 9` (the cmov: the branch and the write share the block), `b2: ret`.
use super::*;
use crate::PcodeBasicBlock;
use crate::midend::builder::materialize::test_support::test_options;
use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn mk(
    seq: u32,
    address: u64,
    opcode: PcodeOpcode,
    out: Option<Varnode>,
    ins: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output: out,
        inputs: ins,
        asm_mnemonic: None,
    }
}

fn cbranch(seq: u32, address: u64, target: u64, cond: Varnode) -> PcodeOp {
    mk(
        seq,
        address,
        PcodeOpcode::CBranch,
        None,
        vec![Varnode::constant(target as i64, 8), cond],
    )
}

fn cmov_with_inner_branch() -> PcodeFunction {
    let rax = reg(0, 8);
    let rdi = reg(0x38, 8);
    let b0 = vec![
        mk(
            0,
            0x1000,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(18, 8)],
        ),
        mk(
            1,
            0x1004,
            PcodeOpcode::IntEqual,
            Some(uniq(0x10, 1)),
            vec![rdi.clone(), Varnode::constant(0, 8)],
        ),
        cbranch(2, 0x1008, 0x1030, uniq(0x10, 1)),
    ];
    let b1 = vec![
        mk(
            3,
            0x1010,
            PcodeOpcode::IntAdd,
            Some(rax.clone()),
            vec![rdi.clone(), Varnode::constant(28, 8)],
        ),
        mk(
            4,
            0x1014,
            PcodeOpcode::IntNotEqual,
            Some(uniq(0x20, 1)),
            vec![rdi, Varnode::constant(1, 8)],
        ),
        cbranch(5, 0x1018, 0x1030, uniq(0x20, 1)),
        mk(
            6,
            0x1018,
            PcodeOpcode::Copy,
            Some(rax),
            vec![Varnode::constant(9, 8)],
        ),
    ];
    let b2 = vec![
        mk(
            7,
            0x1030,
            PcodeOpcode::IntAdd,
            Some(reg(0, 4)),
            vec![reg(0, 4), reg(0x30, 4)],
        ),
        mk(
            8,
            0x1034,
            PcodeOpcode::IntZExt,
            Some(reg(0, 8)),
            vec![reg(0, 4)],
        ),
        mk(
            9,
            0x1038,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8)],
        ),
    ];
    let blk = |index, start, successors, ops| PcodeBasicBlock {
        index,
        start_address: start,
        successors,
        ops,
    };
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1, 2], b0),
            blk(1, 0x1010, vec![2], b1),
            blk(2, 0x1030, Vec::new(), b2),
        ],
    }
}

#[test]
fn a_cmov_default_survives_the_join_select() {
    let pcode = cmov_with_inner_branch();
    let options = test_options();
    let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    let function = builder.build_hir_pass("cmov_merge", 0x1000).expect("build");
    let body = format!("{:?}", function.body);
    // The join reads `rax` from the guarded `rdi + 28` write as well as the
    // two constants; a select of just the two constants is wrong for every
    // `rdi` other than 0 and 1.
    assert!(
        !body.contains("Select"),
        "the join was folded to a select that drops the `rdi + 28` default: {body}"
    );
}

/// `mov eax, 10` in a predecessor, then `mov edx, 20; mov eax, 30; cmovle eax,
/// edx; add eax, esi; ret`: the return reads the select, which is the guarded
/// write's variable and not the register's name (which holds the default).
fn cmov_then_add_after_a_predecessor() -> PcodeFunction {
    let (rax, rdx) = (reg(0, 8), reg(0x10, 8));
    let (eax, edx, esi) = (reg(0, 4), reg(0x10, 4), reg(0x30, 4));
    let (cond, skip, held) = (uniq(0x108, 1), uniq(0x110, 1), uniq(0x118, 4));
    let target = Varnode::constant(0x1028, 8);
    let b0 = vec![
        mk(
            0,
            0x1000,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(10, 8)],
        ),
        mk(
            1,
            0x1004,
            PcodeOpcode::IntSLess,
            Some(cond.clone()),
            vec![esi.clone(), Varnode::constant(-5, 4)],
        ),
        cbranch(2, 0x1008, 0x1040, cond.clone()),
    ];
    let b1 = vec![
        mk(
            3,
            0x1010,
            PcodeOpcode::Copy,
            Some(rdx),
            vec![Varnode::constant(20, 8)],
        ),
        mk(
            4,
            0x1014,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(30, 8)],
        ),
        mk(5, 0x1018, PcodeOpcode::Copy, Some(held.clone()), vec![edx]),
        mk(
            6,
            0x1018,
            PcodeOpcode::IntZExt,
            Some(rax.clone()),
            vec![eax.clone()],
        ),
        mk(
            7,
            0x1018,
            PcodeOpcode::BoolNegate,
            Some(skip.clone()),
            vec![cond],
        ),
        mk(8, 0x1018, PcodeOpcode::CBranch, None, vec![target, skip]),
        mk(9, 0x1018, PcodeOpcode::Copy, Some(eax.clone()), vec![held]),
        mk(
            10,
            0x1028,
            PcodeOpcode::IntAdd,
            Some(eax.clone()),
            vec![eax.clone(), esi],
        ),
        mk(11, 0x102c, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
        mk(12, 0x1030, PcodeOpcode::Return, None, vec![reg(0x288, 8)]),
    ];
    let b2 = vec![mk(
        13,
        0x1040,
        PcodeOpcode::Return,
        None,
        vec![reg(0x288, 8)],
    )];
    let blk = |index, start, successors, ops| PcodeBasicBlock {
        index,
        start_address: start,
        successors,
        ops,
    };
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1, 2], b0),
            blk(1, 0x1010, Vec::new(), b1),
            blk(2, 0x1040, Vec::new(), b2),
        ],
    }
}

#[test]
fn a_return_after_a_cmov_reads_the_guarded_variable() {
    let pcode = cmov_then_add_after_a_predecessor();
    let options = test_options();
    let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    let function = builder.build_hir_pass("cmov_ret", 0x1000).expect("build");
    let text = format!("{:?}", function.body);
    // The cmov block's return (the first one): it must read the variable the
    // guarded write updates, not `rax`, which holds the default alone.
    let ret = text.find("Return(Some").expect("a return");
    let end = text[ret..]
        .find("else_body")
        .map_or(text.len(), |n| ret + n);
    let value = &text[ret..end];
    assert!(
        !value.contains("Var(\"rax\")") && value.contains("Var(\"xVar0\")"),
        "the return does not read the guarded variable: {value}"
    );
}

/// `if (rdi >= 2) { eax = 300; cmovz eax, ecx (200) } else { eax = 100 }`,
/// then one store of `eax` after the join, in the p-code shape SLEIGH gives
/// x86-64: the cmov holds its source in a temporary and skips the 32-bit write
/// with a branch to the next instruction.
fn cmov_as_the_last_write_of_one_side() -> PcodeFunction {
    let (rax, eax, rcx, ecx) = (reg(0, 8), reg(0, 4), reg(8, 8), reg(8, 4));
    let (rdi, rsi, rdx) = (reg(0x38, 8), reg(0x30, 8), reg(0x10, 8));
    let (less, zero, held, skip) = (uniq(0x10, 1), reg(0x206, 1), uniq(0x30, 4), uniq(0x40, 1));
    let write = |seq, address, out: &Varnode, value| {
        mk(
            seq,
            address,
            PcodeOpcode::Copy,
            Some(out.clone()),
            vec![Varnode::constant(value, 8)],
        )
    };
    let b0 = vec![
        mk(
            0,
            0x1000,
            PcodeOpcode::IntSLess,
            Some(less.clone()),
            vec![rdi, Varnode::constant(2, 8)],
        ),
        // `jl` to the arm that only writes 100.
        cbranch(1, 0x1004, 0x1040, less),
    ];
    let b1 = vec![
        mk(
            2,
            0x1010,
            PcodeOpcode::IntEqual,
            Some(zero.clone()),
            vec![rsi, Varnode::constant(0, 8)],
        ),
        write(3, 0x1014, &rcx, 200),
        write(4, 0x1018, &rax, 300),
        mk(5, 0x101c, PcodeOpcode::Copy, Some(held.clone()), vec![ecx]),
        mk(
            6,
            0x101c,
            PcodeOpcode::IntZExt,
            Some(rax.clone()),
            vec![eax.clone()],
        ),
        mk(
            7,
            0x101c,
            PcodeOpcode::BoolNegate,
            Some(skip.clone()),
            vec![zero],
        ),
        cbranch(8, 0x101c, 0x1020, skip),
        mk(9, 0x101c, PcodeOpcode::Copy, Some(eax.clone()), vec![held]),
        mk(
            10,
            0x1020,
            PcodeOpcode::Branch,
            None,
            vec![Varnode::constant(0x1050, 8)],
        ),
    ];
    let b2 = vec![write(11, 0x1040, &rax, 100)];
    let b3 = vec![
        mk(
            12,
            0x1050,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(0, 8), rdx, eax],
        ),
        mk(
            13,
            0x1054,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8)],
        ),
    ];
    let blk = |index, start, successors, ops| PcodeBasicBlock {
        index,
        start_address: start,
        successors,
        ops,
    };
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![2, 1], b0),
            blk(1, 0x1010, vec![3], b1),
            blk(2, 0x1040, vec![3], b2),
            blk(3, 0x1050, Vec::new(), b3),
        ],
    }
}

fn render_x64(pcode: &PcodeFunction) -> Result<String, MlilPreviewError> {
    use crate::midend::orchestrate::builder_names::render_mlil_preview;

    let mut options = test_options();
    options.calling_convention = crate::midend::CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
    render_mlil_preview(pcode, "cmov_last_write", 0x1000, &options)
}

#[test]
fn a_cmov_is_not_the_unconditional_value_its_block_passes_to_the_join() {
    let code = render_x64(&cmov_as_the_last_write_of_one_side()).expect("render");

    // 300 is what the block leaves when the cmov does not move.
    assert!(
        code.contains("xVar1 = 300;")
            && code.contains("xVar0 = param_2 != 0;")
            && code.contains("xVar0 ? (uint)xVar1 : 200;"),
        "the value the cmov keeps was folded away or the arms are swapped:\n{code}"
    );
}

/// `if (rdi >= 2) { <moves> } else { r8 = 100 }`, then one store of `r8` (the
/// fifth argument) after the join. Each move is a predicated `r8 = value` that
/// its own condition skips, given as the condition's p-code and the value, and
/// nothing else in the block writes `r8`.
fn predicated_moves_on_one_side(moves: Vec<(PcodeOpcode, Vec<Varnode>, i64)>) -> PcodeFunction {
    let mut pcode = cmov_as_the_last_write_of_one_side();
    let (r8, r8d) = (reg(0x80, 8), reg(0x80, 4));
    let mut ops = vec![pcode.blocks[1].ops[0].clone()];
    // The last move ends where the block's closing branch is, at 0x1020.
    let start = 0x1020 - 4 * moves.len() as u64;
    for (index, (opcode, inputs, value)) in (0u32..).zip(moves) {
        let (seq, address) = (20 + index * 3, start + u64::from(index) * 4);
        let skip = uniq(0x40, 1);
        ops.push(mk(seq, address, opcode, Some(skip.clone()), inputs));
        ops.push(cbranch(seq + 1, address, address + 4, skip));
        ops.push(mk(
            seq + 2,
            address,
            PcodeOpcode::Copy,
            Some(r8.clone()),
            vec![Varnode::constant(value, 8)],
        ));
    }
    ops.extend(pcode.blocks[1].ops.pop());
    pcode.blocks[1].ops = ops;
    pcode.blocks[2].ops[0].output = Some(r8);
    pcode.blocks[3].ops[0].inputs[2] = r8d;
    pcode
}

#[test]
fn a_cmov_with_no_earlier_write_in_its_block_keeps_the_value_that_reached_it() {
    let zero = reg(0x206, 1);
    let code = render_x64(&predicated_moves_on_one_side(vec![(
        PcodeOpcode::BoolNegate,
        vec![zero],
        200,
    )]))
    .expect("render");
    assert!(
        code.contains("= param_2 != 0;") && code.contains("? param_5 : 200;"),
        "the skipped move does not leave the argument in place:\n{code}"
    );
}

#[test]
fn opposite_predicated_moves_leave_no_earlier_value() {
    let zero = reg(0x206, 1);
    let code = render_x64(&predicated_moves_on_one_side(vec![
        (PcodeOpcode::BoolNegate, vec![zero.clone()], 200),
        (
            PcodeOpcode::IntNotEqual,
            vec![zero, Varnode::constant(0, 1)],
            300,
        ),
    ]))
    .expect("render");
    // One of the two always moves, so the argument is never what is stored.
    assert!(
        code.contains("= param_2 == 0;")
            && code.contains("? 200 : 300;")
            && !code.contains("param_5"),
        "a value neither move leaves is read:\n{code}"
    );
}

#[test]
fn independent_predicated_moves_can_both_be_skipped() {
    let (zero, rdi) = (reg(0x206, 1), reg(0x38, 8));
    let code = render_x64(&predicated_moves_on_one_side(vec![
        (PcodeOpcode::BoolNegate, vec![zero], 200),
        (
            PcodeOpcode::IntNotEqual,
            vec![rdi, Varnode::constant(7, 8)],
            300,
        ),
    ]))
    .expect("render");
    assert!(
        code.contains("? param_5 : 200 : 300;"),
        "a path that skips both moves is lost:\n{code}"
    );
}

#[test]
fn predicated_in_place_self_update_is_not_applied_twice() {
    let mut pcode = cmov_as_the_last_write_of_one_side();
    let (r8, r8d) = (reg(0x80, 8), reg(0x80, 4));
    let zero = reg(0x206, 1);
    let skip = uniq(0x40, 1);
    let mut ops = vec![pcode.blocks[1].ops[0].clone()];
    ops.push(mk(
        20,
        0x101c,
        PcodeOpcode::BoolNegate,
        Some(skip.clone()),
        vec![zero],
    ));
    ops.push(cbranch(21, 0x101c, 0x1020, skip));
    ops.push(mk(
        22,
        0x101c,
        PcodeOpcode::IntAdd,
        Some(r8.clone()),
        vec![r8.clone(), Varnode::constant(5, 8)],
    ));
    ops.extend(pcode.blocks[1].ops.pop());
    pcode.blocks[1].ops = ops;
    pcode.blocks[2].ops[0].output = Some(r8);
    pcode.blocks[3].ops[0].inputs[2] = r8d;

    let code = render_x64(&pcode).expect("render");
    assert!(
        code.contains("param_5 += 5;") || code.contains("param_5 = param_5 + 5;"),
        "expected predicated in-place update:\n{code}"
    );
    assert!(
        !code.contains("? param_5 : param_5 + 5"),
        "in-place update must not be applied a second time at the join:\n{code}"
    );
}

/// `mov r8, 7; mov rax, 5; cmovne rax, r8; cmovne r8, rsi; return rax + r8`.
/// The first move reads the default the second one may leave in place.
fn a_default_read_by_one_cmov_and_kept_by_the_next() -> PcodeFunction {
    let (rax, rdi, rsi, r8) = (reg(0, 8), reg(0x38, 8), reg(0x30, 8), reg(0x80, 8));
    let constant = |value| Varnode::constant(value, 8);
    let copy = |seq, address, out: &Varnode, value| {
        mk(
            seq,
            address,
            PcodeOpcode::Copy,
            Some(out.clone()),
            vec![value],
        )
    };
    let skip_unless_zero = |seq, address, unique| {
        [
            mk(
                seq,
                address,
                PcodeOpcode::IntEqual,
                Some(uniq(unique, 1)),
                vec![rdi.clone(), constant(0)],
            ),
            cbranch(seq + 1, address, address + 4, uniq(unique, 1)),
        ]
    };
    let mut ops = vec![
        copy(0, 0x1000, &r8, constant(7)),
        copy(1, 0x1004, &rax, constant(5)),
    ];
    ops.extend(skip_unless_zero(2, 0x1008, 0x10));
    ops.push(copy(4, 0x1008, &rax, r8.clone()));
    ops.extend(skip_unless_zero(5, 0x100c, 0x20));
    ops.push(copy(7, 0x100c, &r8, rsi));
    ops.push(mk(
        8,
        0x1010,
        PcodeOpcode::IntAdd,
        Some(rax),
        vec![reg(0, 8), r8],
    ));
    ops.push(mk(9, 0x1014, PcodeOpcode::Return, None, vec![constant(0)]));
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops,
        }],
    }
}

#[test]
fn a_default_survives_a_later_guarded_write_of_its_register() {
    let code = render_x64(&a_default_read_by_one_cmov_and_kept_by_the_next()).expect("render");
    // The register the second move writes has its 7 on the path that skips it.
    let second = code
        .lines()
        .find_map(|line| line.trim().strip_suffix(" = param_2;"))
        .unwrap_or_else(|| panic!("no guarded write of the argument:\n{code}"));
    assert!(
        code.contains(&format!("{second} = 7;")),
        "`{second}` is read with no value when the move is skipped:\n{code}"
    );
}
