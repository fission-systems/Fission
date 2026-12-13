//! Issue #1968: the default value a guarded (cmov) register write selects
//! against reaches the join, and does so only when it is the register's value.
//!
//! Fixtures are one x86-64 block: `rax` is the selected register, `rcx`/`r8`
//! feed the comparison. The tests assert on the lowered statements, never on a
//! particular variable name.
use super::*;
use crate::midend::PreviewBuilder;
use crate::midend::builder::materialize::test_support::test_options;
use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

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
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn mk(seq: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn lower(ops: Vec<PcodeOp>) -> Vec<PreHirStmt> {
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops,
        }],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower the cmov block")
}

/// The variable the first unconditional assignment writes, and the one the
/// assignment inside the guard writes (with its right-hand side).
fn default_and_guarded(stmts: &[PreHirStmt]) -> (String, String, PreHirExpr) {
    let default = stmts
        .iter()
        .find_map(|stmt| match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => Some(name.clone()),
            _ => None,
        })
        .expect("an unconditional default assignment");
    let (guarded, rhs) = stmts
        .iter()
        .find_map(|stmt| match stmt {
            PreHirStmt::If { then_body, .. } => then_body.iter().find_map(|inner| match inner {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs,
                    ..
                } => Some((name.clone(), rhs.clone())),
                _ => None,
            }),
            _ => None,
        })
        .expect("an assignment inside the guard");
    (default, guarded, rhs)
}

/// `mov rax, 3; <between>; cmp rcx, r8; cmovl rax, rcx; add rax, 1; ret`.
fn select_after(between: Option<PcodeOp>) -> Vec<PcodeOp> {
    let rax = reg(0x0, 8);
    let rcx = reg(0x08, 8);
    let r8 = reg(0x80, 8);
    let cond = uniq(0x108, 1);
    let selected = uniq(0x110, 8);
    let mut ops = vec![mk(
        0,
        PcodeOpcode::Copy,
        Some(rax.clone()),
        vec![Varnode::constant(3, 8)],
    )];
    if let Some(op) = between {
        ops.push(op);
    }
    let n = ops.len() as u32;
    ops.extend([
        mk(
            n,
            PcodeOpcode::IntLess,
            Some(cond.clone()),
            vec![rcx.clone(), r8],
        ),
        mk(
            n + 1,
            PcodeOpcode::CBranch,
            None,
            vec![
                Varnode {
                    space_id: 3,
                    offset: 0x1000 + u64::from(n) + 3,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                },
                cond,
            ],
        ),
        mk(n + 2, PcodeOpcode::Copy, Some(rax.clone()), vec![rcx]),
        mk(
            n + 3,
            PcodeOpcode::IntAdd,
            Some(selected.clone()),
            vec![rax, Varnode::constant(1, 8)],
        ),
        mk(
            n + 4,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8), selected],
        ),
    ]);
    ops
}

/// Control: with nothing between them the guarded write joins the default.
#[test]
fn a_guarded_write_joins_the_default_before_it() {
    let stmts = lower(select_after(None));
    let (default, guarded, _) = default_and_guarded(&stmts);
    assert_eq!(default, guarded, "{stmts:?}");
}

/// A syscall leaves its result in the return register: the `mov rax, 3`
/// before it is not the value the cmov selects against. (`int 0x80` lowers to
/// a CALLOTHER with no output, like `syscall`.)
#[test]
fn a_syscall_between_the_default_and_the_guarded_write_ends_the_join() {
    let syscall = mk(
        1,
        PcodeOpcode::CallOther,
        None,
        vec![Varnode::constant(0x80, 1)],
    );
    let stmts = lower(select_after(Some(syscall)));
    let (default, guarded, _) = default_and_guarded(&stmts);
    assert_ne!(default, guarded, "{stmts:?}");
}

/// `mov rax, 3; callother; and rax, ~1`: a write that reads the register
/// updates the variable that holds it, whatever user op sits between. (ARM's
/// `pop {pc}` lowers to `pc = load; setISAMode; pc &= ~1`.)
#[test]
fn a_self_update_after_a_user_op_keeps_the_register_variable() {
    let rax = reg(0x0, 8);
    let mode = uniq(0x108, 1);
    let ops = vec![
        mk(
            0,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(3, 8)],
        ),
        mk(
            1,
            PcodeOpcode::CallOther,
            None,
            vec![Varnode::constant(0x3e, 4), mode],
        ),
        mk(
            2,
            PcodeOpcode::IntAnd,
            Some(rax.clone()),
            vec![rax.clone(), Varnode::constant(!1i64, 8)],
        ),
        mk(
            3,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8), rax],
        ),
    ];
    let stmts = lower(ops);
    let written: Vec<&String> = stmts
        .iter()
        .filter_map(|stmt| match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(written.len(), 2, "{stmts:?}");
    assert_eq!(written[0], written[1], "{stmts:?}");
}

/// `mov r9, rsi; lea rdi, [r9-16]; cmovb rdi, r9; mov rax, rdi`: the default
/// is computed from the same register the guarded write copies. It is still the
/// value `rdi` holds when the guard is false, so both write one variable.
#[test]
fn a_default_computed_from_the_guarded_source_reaches_the_join() {
    let (rax, rdx, rsi) = (reg(0x0, 8), reg(0x10, 8), reg(0x30, 8));
    let (rdi, r9, cf) = (reg(0x38, 8), reg(0x88, 8), reg(0x200, 1));
    let (lea, source, skip) = (uniq(0x8e00, 8), uniq(0x79700, 8), uniq(0x79800, 1));
    let ops = vec![
        mk(0, PcodeOpcode::Copy, Some(r9.clone()), vec![rsi]),
        mk(
            1,
            PcodeOpcode::IntAdd,
            Some(lea.clone()),
            vec![r9.clone(), Varnode::constant(-16, 8)],
        ),
        mk(2, PcodeOpcode::Copy, Some(rdi.clone()), vec![lea]),
        mk(
            3,
            PcodeOpcode::IntLess,
            Some(cf.clone()),
            vec![rdx, Varnode::constant(0x10000, 8)],
        ),
        mk(4, PcodeOpcode::Copy, Some(source.clone()), vec![r9]),
        mk(5, PcodeOpcode::BoolNegate, Some(skip.clone()), vec![cf]),
        mk(
            6,
            PcodeOpcode::CBranch,
            None,
            vec![
                Varnode {
                    space_id: 3,
                    offset: 0x1008,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                },
                skip,
            ],
        ),
        mk(7, PcodeOpcode::Copy, Some(rdi.clone()), vec![source]),
        mk(8, PcodeOpcode::Copy, Some(rax.clone()), vec![rdi]),
        mk(
            9,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8), rax],
        ),
    ];
    let stmts = lower(ops);
    let guard = stmts
        .iter()
        .position(|stmt| matches!(stmt, PreHirStmt::If { .. }))
        .expect("the guarded write lowers to an if");
    let PreHirStmt::If { then_body, .. } = &stmts[guard] else {
        unreachable!()
    };
    let Some(PreHirStmt::Assign {
        lhs: PreHirLValue::Var(guarded),
        ..
    }) = then_body.first()
    else {
        panic!("an assignment inside the guard: {stmts:?}");
    };
    assert!(
        stmts[..guard].iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if name == guarded
        )),
        "`{guarded}` has no value when the guard is false: {stmts:?}"
    );
}

/// `mov rax, 3; cmovl eax, ecx; add eax, 1; mov rax, zext(eax)`: the guarded
/// 32-bit write shares the 64-bit variable of the constant default, so the
/// value stored is the zero-extended low half, as the machine's 32-bit write is.
#[test]
fn a_narrow_guarded_write_into_a_wide_default_is_zero_extended() {
    let rax = reg(0x0, 8);
    let eax = reg(0x0, 4);
    let ecx = reg(0x08, 4);
    let rcx = reg(0x08, 8);
    let r8 = reg(0x80, 8);
    let cond = uniq(0x108, 1);
    let sum = uniq(0x110, 4);
    let ops = vec![
        mk(
            0,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(3, 8)],
        ),
        mk(1, PcodeOpcode::IntLess, Some(cond.clone()), vec![rcx, r8]),
        mk(
            2,
            PcodeOpcode::CBranch,
            None,
            vec![
                Varnode {
                    space_id: 3,
                    offset: 0x1004,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                },
                cond,
            ],
        ),
        mk(3, PcodeOpcode::Copy, Some(eax.clone()), vec![ecx]),
        mk(
            4,
            PcodeOpcode::IntAdd,
            Some(sum.clone()),
            vec![eax, Varnode::constant(1, 4)],
        ),
        mk(5, PcodeOpcode::IntZExt, Some(rax.clone()), vec![sum]),
        mk(
            6,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8), rax],
        ),
    ];
    let stmts = lower(ops);
    let (default, guarded, rhs) = default_and_guarded(&stmts);
    assert_eq!(default, guarded, "must still join the default: {stmts:?}");
    let u = |bits| NirType::Int {
        bits,
        signed: false,
    };
    let PreHirExpr::Cast {
        ty: outer,
        expr: inner,
    } = &rhs
    else {
        panic!("the guarded value is widened by a cast: {rhs:?}");
    };
    assert_eq!(*outer, u(64), "{rhs:?}");
    assert!(
        matches!(inner.as_ref(), PreHirExpr::Cast { ty, .. } if *ty == u(32)),
        "the low half is taken before it is widened: {rhs:?}"
    );
}
