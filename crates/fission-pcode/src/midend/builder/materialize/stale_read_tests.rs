//! A read gets the value its register had there, whatever name it came out
//! under (`stale_reads.rs`).
//!
//! Like `split_join_tests`, every fixture merges a register in a function with
//! a call, which the scalar-SSA emission plan declines, and runs the emitted
//! body against the original p-code.
use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, register};
use super::split_join_tests::{
    Block, call, function, goto, goto_if_zero, low_half, rax, ret, save_param, saved,
};
use super::*;
use crate::midend::builder::materialize::test_support::{constant, op, test_options, varnode};
use crate::midend::builder::stale_reads::CarrierCopy;

/// Whether the scalar-SSA emission plan left the return register alone: what it
/// takes it names itself, and the repairs have nothing to do.
fn plan_leaves_the_result(builder: &PreviewBuilder<'_>) -> bool {
    let mut planned = builder.ssa_emission.storages.iter();
    planned.all(|storage| storage.offset != rax().offset)
}

/// `if (param == 7) { eax = 3; if (eax != 0) { esi++, edx++ across a call();
/// call(); } return eax; }` in front of `blocks`. The scalar-SSA emission plan
/// refuses the return register where a `return` merges the result of a call
/// with another value, and any other whose value crosses a call.
fn beside_a_call_result(blocks: Vec<Block>) -> PcodeFunction {
    let after = 1 + blocks.len() as u32;
    let flag = varnode(0x900);
    let seven = vec![low_half(register(PARAM_REG)), Varnode::constant(7, 4)];
    let taken = vec![constant(0xa000), flag.clone()];
    let three = vec![Varnode::constant(3, 4)];
    let extend = vec![low_half(rax())];
    let mut all = vec![(
        0x800,
        vec![1, after],
        vec![vec![
            op(0, PcodeOpcode::IntEqual, Some(flag), seven),
            op(0, PcodeOpcode::CBranch, None, taken),
        ]],
    )];
    all.extend(blocks.into_iter().map(|(start, successors, code)| {
        let successors = successors.into_iter().map(|block| block + 1).collect();
        (start, successors, code)
    }));
    let across_a_call = [0x30, 0x10].map(|offset| {
        let half = low_half(register(offset));
        let terms = vec![half.clone(), Varnode::constant(1, 4)];
        let zero = vec![Varnode::constant(0, 4)];
        (
            op(0, PcodeOpcode::Copy, Some(half.clone()), zero),
            op(0, PcodeOpcode::IntAdd, Some(half), terms),
        )
    });
    let (set, use_them): (Vec<_>, Vec<_>) = across_a_call.into_iter().unzip();
    let set_three = vec![
        op(0, PcodeOpcode::Copy, Some(low_half(rax())), three),
        op(0, PcodeOpcode::IntZExt, Some(rax()), extend),
    ];
    all.extend([
        (
            0xa000,
            vec![after + 1, after + 2],
            vec![set_three, goto_if_zero(low_half(rax()), 0xc000)],
        ),
        (0xb000, vec![after + 2], vec![set, call(), use_them, call()]),
        (0xc000, vec![], vec![ret()]),
    ]);
    function(all)
}

/// A builder that repairs stale reads, whatever the environment says.
fn repairing<'a>(
    pcode: &'a PcodeFunction,
    options: &'a MlilPreviewOptions,
    context: Option<&'a PreviewTypeContext>,
) -> PreviewBuilder<'a> {
    let mut builder = PreviewBuilder::new(pcode, options, context);
    builder.join_web.follows_reads = true;
    builder
}

fn planned_copies(builder: &PreviewBuilder<'_>) -> Vec<CarrierCopy> {
    let repairs = builder.join_web.stale_reads.iter();
    repairs
        .flat_map(|repairs| repairs.carriers())
        .flat_map(|carrier| carrier.copies.clone())
        .collect()
}

fn rdx() -> Varnode {
    register(0x10)
}

fn rbp() -> Varnode {
    register(0x28)
}

/// A 32-bit write and its zero extension over the whole register `to`.
fn set(to: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Vec<PcodeOp> {
    let low = low_half(to.clone());
    vec![
        op(0, opcode, Some(low.clone()), inputs),
        op(0, PcodeOpcode::IntZExt, Some(to), vec![low]),
    ]
}

fn mov(to: Varnode, value: i64) -> Vec<PcodeOp> {
    set(to, PcodeOpcode::Copy, vec![Varnode::constant(value, 4)])
}

fn copy(to: Varnode, from: Varnode) -> Vec<PcodeOp> {
    set(to, PcodeOpcode::Copy, vec![low_half(from)])
}

/// `to = from + value`.
fn add(to: Varnode, from: Varnode, value: i64) -> Vec<PcodeOp> {
    let terms = vec![low_half(from), Varnode::constant(value, 4)];
    set(to, PcodeOpcode::IntAdd, terms)
}

/// `to = [saved]`.
fn load(to: Varnode) -> Vec<PcodeOp> {
    let read = low_half(varnode(0x800));
    let from = vec![constant(3), saved()];
    let mut ops = vec![op(0, PcodeOpcode::Load, Some(read.clone()), from)];
    ops.extend(set(to, PcodeOpcode::Copy, vec![read]));
    ops
}

fn assert_built_right(pcode: &PcodeFunction) {
    let options = test_options();
    let mut builder = repairing(pcode, &options, None);
    let entry = pcode.blocks[0].start_address;
    let hir = builder.build_hir("fixture", entry).expect("body");
    assert!(plan_leaves_the_result(&builder));
    assert_body_matches_pcode(pcode, &hir.body);
}

/// `eax = call() + 2; if (param != 0) eax = call(); return eax + 1`. The value
/// graph has no write for a call's result, and so no phi for this merge.
#[test]
fn a_merge_with_the_result_of_a_call_is_read_as_one() {
    assert_built_right(&function(vec![
        (
            0x1000,
            vec![1, 2],
            vec![
                save_param(),
                call(),
                add(rax(), rax(), 2),
                goto_if_zero(low_half(saved()), 0x3000),
            ],
        ),
        (0x2000, vec![2], vec![call()]),
        (0x3000, vec![3], vec![]),
        (0x4000, vec![], vec![add(rax(), rax(), 1), ret()]),
    ]));
}

/// `test edx, edx`, as far as `je` reads it.
fn test_edx() -> Vec<PcodeOp> {
    let (edx, both) = (low_half(rdx()), low_half(varnode(0x880)));
    vec![
        op(
            0,
            PcodeOpcode::IntAnd,
            Some(both.clone()),
            vec![edx.clone(), edx],
        ),
        op(
            0,
            PcodeOpcode::IntEqual,
            Some(zero_flag()),
            vec![both, Varnode::constant(0, 4)],
        ),
    ]
}

fn zero_flag() -> Varnode {
    Varnode {
        size: 1,
        ..register(0x206)
    }
}

/// `test edx, edx; mov edx, 0; je out` in a loop: the condition is lowered at
/// the jump, after the instruction that writes its register.
#[test]
fn a_loop_tests_the_flag_it_had_before_it_cleared_it() {
    let taken = vec![constant(0x4000), zero_flag()];
    let je = vec![op(0, PcodeOpcode::CBranch, None, taken)];
    assert_built_right(&beside_a_call_result(vec![
        (
            0x1000,
            vec![1],
            vec![
                save_param(),
                call(),
                copy(rdx(), saved()),
                mov(rax(), 0),
                goto(0x2000),
            ],
        ),
        (
            0x2000,
            vec![2, 3],
            vec![add(rax(), rax(), 1), test_edx(), mov(rdx(), 0), je],
        ),
        (0x3000, vec![1], vec![goto(0x2000)]),
        (0x4000, vec![], vec![add(rax(), rax(), 1), ret()]),
    ]));
}

/// Both arms of a loop change the register the next pass updates.
#[test]
fn an_update_in_a_loop_starts_from_the_merged_value() {
    assert_built_right(&function(vec![
        (
            0x1000,
            vec![1, 2],
            vec![
                save_param(),
                call(),
                mov(rdx(), 1),
                mov(rbp(), 1),
                goto_if_zero(low_half(saved()), 0x3000),
            ],
        ),
        (0x2000, vec![3], vec![load(rax()), goto(0x4000)]),
        (0x3000, vec![3], vec![mov(rax(), 1)]),
        (
            0x4000,
            vec![4, 2],
            vec![add(rbp(), rbp(), 1), goto_if_zero(low_half(rax()), 0x3000)],
        ),
        (0x5000, vec![], vec![add(rax(), rbp(), 1), ret()]),
    ]));
}

/// A guard whose arm ends in the write the join reads, jumped to from inside
/// that arm as well: the jump brings the value under the name it had.
#[test]
fn a_join_entered_from_inside_an_arm_keeps_the_name_it_reads() {
    assert_built_right(&function(vec![
        (
            0x1000,
            vec![1, 5],
            vec![
                save_param(),
                call(),
                mov(rbp(), 0),
                add(rax(), rbp(), 1),
                goto_if_zero(low_half(rbp()), 0x6000),
            ],
        ),
        (
            0x2000,
            vec![2, 5],
            vec![call(), goto_if_zero(low_half(saved()), 0x6000)],
        ),
        (0x3000, vec![3], vec![mov(rax(), 0)]),
        (0x4000, vec![4], vec![mov(rbp(), 0)]),
        (
            0x5000,
            vec![5, 4],
            vec![goto_if_zero(low_half(rax()), 0x5000)],
        ),
        (
            0x6000,
            vec![],
            vec![add(rbp(), rax(), 1), add(rax(), rbp(), 1), ret()],
        ),
    ]));
}

/// `call(); if (param != 0) eax = 5; else eax = call(); return eax`.
fn exit_register_written_twice() -> PcodeFunction {
    let ret = vec![op(0, PcodeOpcode::Return, None, vec![rax()])];
    function(vec![
        (
            0x1000,
            vec![1, 2],
            vec![
                save_param(),
                call(),
                goto_if_zero(low_half(saved()), 0x3000),
            ],
        ),
        (0x2000, vec![3], vec![mov(rax(), 5), goto(0x4000)]),
        (0x3000, vec![3], vec![call()]),
        (0x4000, vec![], vec![ret]),
    ])
}

#[test]
fn a_function_that_returns_nothing_gets_no_variable_for_its_exit_register() {
    let pcode = exit_register_written_twice();
    let options = test_options();
    let void = PreviewTypeContext {
        function_hints: Some(NirFunctionHints {
            return_type_name: Some("void".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let is_repaired = |context| {
        let mut builder = repairing(&pcode, &options, context);
        builder.build_hir("fixture", 0x1000).expect("body");
        !planned_copies(&builder).is_empty()
    };
    assert!(is_repaired(None), "the fixture reads no stale name");
    assert!(!is_repaired(Some(&void)));
}

/// `call(); eax = 1; if (param != 0) eax = [param]; return eax`. The shared
/// `return` states what the first block left in the register, and that is read
/// on the way straight from there, never after the second write.
#[test]
fn a_shared_return_reads_what_each_way_in_left() {
    let pcode = beside_a_call_result(vec![
        (
            0x1000,
            vec![1, 2],
            vec![
                save_param(),
                call(),
                mov(rax(), 1),
                goto_if_zero(low_half(saved()), 0x3000),
            ],
        ),
        (0x2000, vec![2], vec![load(rax())]),
        (0x3000, vec![], vec![ret()]),
    ]);
    assert_built_right(&pcode);
    let options = test_options();
    let mut builder = repairing(&pcode, &options, None);
    builder.build_hir("fixture", 0x800).expect("body");
    let planned = planned_copies(&builder);
    assert!(planned.is_empty(), "{planned:?}");
}

/// `if (p != 0) { if (low(p) != 0) p += 8; do { p += 8; } while (low(p) == 0); }
/// call(); return p + 1`. A parameter has its register's value from the start,
/// so the first two tests need no variable. (The value the loop starts with is
/// still read under the wrong name: that merge has no write on one way in.)
#[test]
fn a_parameter_read_before_its_register_is_written_keeps_its_name() {
    let param = || register(PARAM_REG);
    let advance = || {
        let terms = vec![param(), Varnode::constant(8, 8)];
        vec![op(0, PcodeOpcode::IntAdd, Some(param()), terms)]
    };
    let pcode = function(vec![
        (
            0x1000,
            vec![1, 4],
            vec![save_param(), goto_if_zero(param(), 0x5000)],
        ),
        (
            0x2000,
            vec![2, 3],
            vec![goto_if_zero(low_half(saved()), 0x4000)],
        ),
        (0x3000, vec![3], vec![advance()]),
        (
            0x4000,
            vec![3, 4],
            vec![advance(), goto_if_zero(low_half(param()), 0x4000)],
        ),
        (0x5000, vec![], vec![call(), add(rax(), param(), 1), ret()]),
    ]);
    let options = test_options();
    let mut builder = repairing(&pcode, &options, None);
    builder.build_hir("fixture", 0x1000).expect("body");
    let copies = planned_copies(&builder);
    assert!(copies.iter().all(|copy| copy.block != 0), "{copies:?}");
}

/// `flag = low(param) == 0; param = 0; if (!flag) { call(); param = [param]; }
/// return param + 1`. What is kept of the parameter for the jump is the part
/// the comparison reads.
#[test]
fn a_kept_part_of_a_parameter_leaves_out_the_rest() {
    let param = || register(PARAM_REG);
    let assign = |opcode, inputs| vec![op(0, opcode, Some(param()), inputs)];
    let zero = vec![low_half(param()), Varnode::constant(0, 4)];
    let compare = op(0, PcodeOpcode::IntEqual, Some(zero_flag()), zero);
    let je = op(
        0,
        PcodeOpcode::CBranch,
        None,
        vec![constant(0x3000), zero_flag()],
    );
    let clear = assign(PcodeOpcode::Copy, vec![Varnode::constant(0, 8)]);
    let load = assign(PcodeOpcode::Load, vec![constant(3), saved()]);
    let pcode = function(vec![
        (
            0x1000,
            vec![1, 2],
            vec![save_param(), vec![compare], clear, vec![je]],
        ),
        (0x2000, vec![2], vec![call(), load]),
        (0x3000, vec![], vec![add(rax(), param(), 1), ret()]),
    ]);
    assert_built_right(&pcode);
    let options = test_options();
    let mut builder = repairing(&pcode, &options, None);
    builder.build_hir("fixture", 0x1000).expect("body");
    let kept: Vec<_> = (planned_copies(&builder).into_iter())
        .filter(|copy| copy.block == 0)
        .map(|copy| copy.value)
        .collect();
    let half = type_from_size(4, false);
    assert!(
        matches!(&kept[..], [PreHirExpr::Cast { ty, .. }] if *ty == half),
        "{kept:?}"
    );
}
