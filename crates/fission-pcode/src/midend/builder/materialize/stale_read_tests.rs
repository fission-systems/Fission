//! A read gets the value its register had there, whatever name it came out
//! under (`stale_reads.rs`).
//!
//! Like `split_join_tests`, every fixture merges a register in a function with
//! a call, which the scalar-SSA emission plan declines, and runs the emitted
//! body against the original p-code.
use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, free_vars, register};
use super::join_web_repair_tests::{options as arm32_options, reg, two_nested_movw_movt_arms};
use super::split_join_tests::{
    Block, a_join_named_after_one_of_its_writes, call, function, goto, goto_if_zero, low_half, rax,
    ret, save_param, saved,
};
use super::*;
use crate::midend::builder::join_web::reads_before_assignment;
use crate::midend::builder::materialize::test_support::{
    constant, in_forced_fcs_run, op, test_options, varnode,
};
use crate::midend::builder::stale_reads::{CarrierCopy, HEAD, ReadAt};
use crate::midend::{CallEdgeKind, CallTargetProvenance, CallTargetRef};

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
    assert_built_right(&merges_a_call_result());
}

/// `eax = call() + 2; if (param != 0) eax = call(); return eax + 1`.
fn merges_a_call_result() -> PcodeFunction {
    function(vec![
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
    ])
}

/// The repair lowers the function again from where the first lowering's prelude
/// left it.
#[test]
fn a_repair_does_not_run_the_prelude_again() {
    use crate::midend::builder::join_web::PRELUDE_RUNS;
    let pcode = merges_a_call_result();
    let options = test_options();
    let mut builder = repairing(&pcode, &options, None);
    PRELUDE_RUNS.with(|runs| runs.set(0));
    let hir = builder.build_hir("fixture", 0x1000).expect("body");
    assert!(builder.join_web.stale_reads.is_some(), "no repair was kept");
    assert_eq!(PRELUDE_RUNS.with(|runs| runs.get()), 1);
    assert_body_matches_pcode(&pcode, &hir.body);
}

/// A rebuild that takes over a join web or a split join's copies resumes from
/// the first lowering's prelude too, as the rebuild that made them did: a
/// prelude of its own could refuse the SSA plan that the lowering it repairs
/// was made with.
#[test]
fn a_repair_that_takes_over_a_join_does_not_run_the_prelude_again() {
    use crate::midend::builder::join_web::PRELUDE_RUNS;
    use crate::midend::builder::split_joins::SplitJoinCopy;
    let pcode = merges_a_call_result();
    let options = test_options();
    let preludes_of_a_rebuild = |take_over: fn(&mut PreviewBuilder<'_>)| {
        let mut builder = repairing(&pcode, &options, None);
        let mut resume = None;
        builder
            .build_hir_pass_with_checkpoint("fixture", 0x1000, &mut None, &mut resume)
            .expect("first lowering");
        take_over(&mut builder);
        PRELUDE_RUNS.with(|runs| runs.set(0));
        drop(builder.rebuild_with_stale_read_repairs(0x1000, resume));
        PRELUDE_RUNS.with(|runs| runs.get())
    };

    assert_eq!(preludes_of_a_rebuild(|_| ()), 0, "no join to take over");
    let with_copies = preludes_of_a_rebuild(|builder| {
        builder.join_web.edge_copies = std::rc::Rc::new(vec![SplitJoinCopy {
            block: 0,
            join: "joined".to_string(),
            value: PreHirExpr::Const(0, NirType::Unknown),
        }]);
    });
    assert_eq!(with_copies, 0, "split-join copies");
    let with_web = preludes_of_a_rebuild(|builder| {
        builder.join_web.seed = Some(Default::default());
    });
    assert_eq!(with_web, 0, "a join web");
}

/// The repair of a function rebuilt with a split join's copies sets them on the
/// prelude it resumes from. Without them it would not be the lowering it
/// repairs, and would be thrown away.
#[test]
fn a_repair_keeps_the_copies_of_a_split_join() {
    use crate::midend::builder::join_web::PRELUDE_RUNS;
    let pcode = a_join_named_after_one_of_its_writes();
    let options = test_options();
    let mut builder = repairing(&pcode, &options, None);
    PRELUDE_RUNS.with(|runs| runs.set(0));
    let hir = builder.build_hir("fixture", 0x1000).expect("body");
    assert!(!builder.join_web.edge_copies.is_empty(), "no split join");
    assert!(builder.join_web.stale_reads.is_some(), "no repair was kept");
    assert_eq!(PRELUDE_RUNS.with(|runs| runs.get()), 1);
    assert_body_matches_pcode(&pcode, &hir.body);
}

/// The same for a join web. Block 1 loads `r1`, tests it, increments it and
/// then jumps, so the condition is read from a variable the repair makes.
#[test]
fn a_repair_keeps_the_names_of_a_join_web() {
    use crate::midend::builder::join_web::PRELUDE_RUNS;
    let mut pcode = two_nested_movw_movt_arms();
    let r1 = || reg(0x24);
    let is_zero = || varnode(0x940);
    let space = || Varnode::constant(3, 8);
    let constant = |value| Varnode::constant(value, 4);
    let from = vec![space(), varnode(0x950)];
    let tested = vec![r1(), constant(0)];
    let summed = vec![r1(), constant(1)];
    let stored = vec![space(), varnode(0x960), r1()];
    let inserted = [
        op(0x70, PcodeOpcode::Load, Some(r1()), from),
        op(0x71, PcodeOpcode::IntEqual, Some(is_zero()), tested),
        op(0x72, PcodeOpcode::IntAdd, Some(r1()), summed),
        op(0x73, PcodeOpcode::Store, None, stored),
    ];
    let block = &mut pcode.blocks[1].ops;
    let jump = block.len() - 1;
    block[jump].inputs[1] = is_zero();
    let inserted = (0..).zip(inserted).map(|(i, mut op)| {
        op.address = 0x1100 + 4 * i;
        op
    });
    block.splice(jump..jump, inserted);
    let options = arm32_options();
    let mut builder = repairing(&pcode, &options, None);
    PRELUDE_RUNS.with(|runs| runs.set(0));
    builder.build_hir("fixture", 0x1000).expect("body");
    let join = &builder.telemetry.materialization;
    assert_eq!(join.join_web_repaired_count, 1, "no join web");
    assert!(builder.join_web.stale_reads.is_some(), "no repair was kept");
    assert_eq!(PRELUDE_RUNS.with(|runs| runs.get()), 1);
}

/// The rebuild's work budget pays for the prelude it did not run: what a budget
/// lets through does not depend on the shortcut.
#[test]
fn resuming_charges_the_work_the_prelude_charged() {
    use fission_core::work_budget::{StageWorkLimits, WorkMeter, with_work_scope};
    // The prelude looks at every load for a stack slot, which is work.
    let pcode = function(vec![(
        0x1000,
        vec![],
        vec![
            save_param(),
            load(rsi()),
            call(),
            add(rax(), rax(), 1),
            ret(),
        ],
    )]);
    let options = test_options();
    let meter = || WorkMeter::new(StageWorkLimits::UNLIMITED);

    let prelude = meter();
    let mut alone = repairing(&pcode, &options, None);
    with_work_scope(prelude.clone(), || alone.run_prelude("fixture", 0x1000)).expect("prelude");
    let mut first = repairing(&pcode, &options, None);
    let mut resume = None;
    with_work_scope(meter(), || {
        first.build_hir_pass_with_checkpoint("fixture", 0x1000, &mut None, &mut resume)
    })
    .expect("first lowering");
    let again = meter();
    let resume = resume.expect("resume point");
    with_work_scope(again.clone(), || drop(resume.resume()));

    assert!(prelude.usage().nir_build > 0);
    assert_eq!(again.usage().nir_build, prelude.usage().nir_build);
}

const CALLEE: u64 = 0x9100;

fn call_callee() -> Vec<PcodeOp> {
    let target = vec![constant(CALLEE as i64)];
    vec![op(0, PcodeOpcode::Call, None, target)]
}

/// A context in which the function at `CALLEE` is `name`.
fn calling(name: &str) -> PreviewTypeContext {
    let mut context = PreviewTypeContext::default();
    let callee = CallTargetRef {
        address: Some(CALLEE),
        symbol: name.to_string(),
        provenance: CallTargetProvenance::Import,
        edge_kind: CallEdgeKind::Direct,
        confidence: 100,
    };
    context.call_target_refs.insert(CALLEE, callee);
    context
}

/// The copies the repair makes in `pcode` where the function at `CALLEE` is
/// `name`, and whether a variable is read unset once the receivers of calls
/// that return nothing are dropped.
fn repaired_calling(pcode: &PcodeFunction, name: &str) -> (usize, bool, Vec<PreHirStmt>) {
    let options = test_options();
    let context = calling(name);
    let mut builder = repairing(pcode, &options, Some(&context));
    let mut hir = builder.build_hir("fixture", 0x1000).expect("body");
    let planned = planned_copies(&builder).len();
    fission_midend_normalize::apply_callsite_type_prop_pass(&mut hir);
    let locals: Vec<String> = hir.locals.iter().map(|local| local.name.clone()).collect();
    let unset = reads_before_assignment(&hir, &locals);
    (planned, unset, hir.body)
}

/// `eax = call(); if (param != 0) eax = <name>(); return eax + 1`, read as
/// one merge. Where `name` returns nothing, its receiver is dropped later, so
/// there is no value for the variable to take from that write: it keeps the
/// one it has, and is not assigned from a local nothing sets.
#[test]
fn a_variable_takes_no_value_from_a_call_that_returns_nothing() {
    let pcode = function(vec![
        (
            0x1000,
            vec![1, 2],
            vec![
                save_param(),
                call(),
                goto_if_zero(low_half(saved()), 0x3000),
            ],
        ),
        (0x2000, vec![2], vec![call_callee()]),
        (0x3000, vec![3], vec![]),
        (0x4000, vec![], vec![add(rax(), rax(), 1), ret()]),
    ]);

    let (planned, unset, body) = repaired_calling(&pcode, "strlen");
    assert!(
        planned == 2 && !unset,
        "the fixture reads no stale name: {body:#?}"
    );

    let (planned, unset, body) = repaired_calling(&pcode, "free");
    assert!(planned == 1 && !unset, "{body:#?}");
}

/// `body` with the statements of its blocks and `if`s in line.
fn in_line(body: &[PreHirStmt]) -> Vec<&PreHirStmt> {
    let mut stmts = Vec::new();
    for stmt in body {
        match stmt {
            PreHirStmt::Block(inner) => stmts.extend(in_line(inner)),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                stmts.extend(in_line(then_body));
                stmts.extend(in_line(else_body));
            }
            _ => stmts.push(stmt),
        }
    }
    stmts
}

fn read_by(stmt: &PreHirStmt) -> Vec<String> {
    let (mut assigned, mut read) = (Vec::new(), Vec::new());
    free_vars(std::slice::from_ref(stmt), &mut assigned, &mut read);
    read
}

/// The names the value `body` returns is computed from, through every
/// assignment.
fn returned_from(body: &[PreHirStmt]) -> Vec<String> {
    let stmts = in_line(body);
    let returns = stmts.iter().filter(|s| matches!(s, PreHirStmt::Return(..)));
    let mut from: Vec<String> = returns.flat_map(|stmt| read_by(stmt)).collect();
    let mut next = 0;
    while let Some(name) = from.get(next).cloned() {
        for stmt in &stmts {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                ..
            } = stmt
            else {
                continue;
            };
            if *lhs == name {
                let new: Vec<String> = read_by(stmt);
                from.extend(
                    new.into_iter()
                        .filter(|n| !from.contains(n))
                        .collect::<Vec<_>>(),
                );
            }
        }
        next += 1;
    }
    from
}

/// The name `body` receives the result of a call of `target` under.
fn receiver_of<'a>(body: &'a [PreHirStmt], target: &str) -> Option<&'a String> {
    in_line(body).into_iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Call { target: called, .. },
            ..
        } if called == target => Some(name),
        _ => None,
    })
}

/// Whether every variable `body` reads is assigned somewhere in it, or is the
/// parameter.
fn reads_only_what_is_set(body: &[PreHirStmt]) -> bool {
    let (mut assigned, mut read) = (Vec::new(), Vec::new());
    free_vars(body, &mut assigned, &mut read);
    read.iter().all(|n| assigned.contains(n) || n == "param_1")
}

/// A call of a function of its own, to tell its result from that of `call()`.
fn call_other() -> Vec<PcodeOp> {
    vec![op(0, PcodeOpcode::Call, None, vec![constant(0x9200)])]
}

/// `eax = call(); if (param != 0) eax = call(); ebp = eax + 1;
/// if (param != 0) <taken> else free(); return eax + 1`: a second merge of
/// `eax`, behind one that leaves it a name set on every way.
fn behind_a_merge(taken: Vec<Vec<PcodeOp>>) -> PcodeFunction {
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
        (0x2000, vec![2], vec![call()]),
        (
            0x3000,
            vec![3, 4],
            vec![
                add(rbp(), rax(), 1),
                goto_if_zero(low_half(saved()), 0x5000),
            ],
        ),
        (0x4000, vec![5], taken),
        (0x5000, vec![5], vec![call_callee()]),
        (0x6000, vec![], vec![add(rax(), rax(), 1), ret()]),
    ])
}

/// Only `other` states the register at the second merge; the way through `free`
/// leaves it undefined. The `return` reads the result of `other`, not the name
/// the first merge left, and no local is read that nothing sets.
#[test]
fn a_merge_reached_past_a_call_that_returns_nothing_reads_the_other_write() {
    let pcode = behind_a_merge(vec![call_other(), goto(0x6000)]);
    let (_, _, body) = repaired_calling(&pcode, "free");
    let result = receiver_of(&body, "sub_9200").expect("the result of `other`");
    assert!(
        returned_from(&body).contains(result),
        "{result} is not returned: {body:#?}"
    );
    assert!(reads_only_what_is_set(&body), "{body:#?}");
}

/// With `free` on both ways no write states the register at the second merge,
/// so it gets no variable: nothing would set one. The first keeps its own.
#[test]
fn a_merge_written_only_by_calls_that_return_nothing_gets_no_variable() {
    let pcode = behind_a_merge(vec![call_callee(), goto(0x6000)]);
    let options = test_options();
    let context = calling("free");
    let mut builder = repairing(&pcode, &options, Some(&context));
    let hir = builder.build_hir("fixture", 0x1000).expect("body");
    let repairs = builder.join_web.stale_reads.iter();
    let copies: Vec<usize> = (repairs.flat_map(|repairs| repairs.carriers()))
        .map(|carrier| carrier.copies.len())
        .collect();
    assert_eq!(copies, [2], "{:#?}", hir.body);
}

/// `ebp = 3; esi = 0; for (;;) { eax = 5; if (param != 0) eax = call(); if
/// (--ebp == 0) break; esi += 1; } return eax + 1`. An FCS run writes the loop
/// as `while (1)` (FCS itself declines a function with a loop, so another driver
/// writes this body), and the variable for the value read after it is assigned
/// on every way to its `break`.
#[test]
fn a_repair_read_past_a_loop_left_by_a_break_is_kept() {
    if !in_forced_fcs_run(concat!(
        module_path!(),
        "::a_repair_read_past_a_loop_left_by_a_break_is_kept"
    )) {
        return;
    }
    let pcode = function(vec![
        (
            0x1000,
            vec![1],
            vec![
                save_param(),
                call(),
                mov(rbp(), 3),
                mov(rsi(), 0),
                goto(0x2000),
            ],
        ),
        (
            0x2000,
            vec![2, 3],
            vec![mov(rax(), 5), goto_if_zero(low_half(saved()), 0x3000)],
        ),
        (0x2800, vec![3], vec![call()]),
        (
            0x3000,
            vec![4, 5],
            vec![add(rbp(), rbp(), -1), goto_if_zero(low_half(rbp()), 0x5000)],
        ),
        (0x4000, vec![1], vec![add(rsi(), rsi(), 1), goto(0x2000)]),
        (0x5000, vec![], vec![add(rax(), rax(), 1), ret()]),
    ]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x1000).expect("body");
    let is_endless = |stmt: &PreHirStmt| {
        matches!(
            stmt,
            PreHirStmt::While {
                cond: PreHirExpr::Const(1, _),
                ..
            }
        )
    };
    assert!(hir.body.iter().any(is_endless), "{:#?}", hir.body);
    assert!(
        builder.join_web.stale_reads.is_some(),
        "the repair was discarded: {:#?}",
        hir.body
    );
    assert_body_matches_pcode(&pcode, &hir.body);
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

fn rsi() -> Varnode {
    register(0x30)
}

/// `to = from + value`, over the whole register.
fn add_whole(to: Varnode, from: Varnode, value: i64) -> Vec<PcodeOp> {
    let terms = vec![from, Varnode::constant(value, 8)];
    vec![op(0, PcodeOpcode::IntAdd, Some(to), terms)]
}

/// `esi = esi + eax`.
fn accumulate() -> Vec<PcodeOp> {
    let terms = vec![low_half(rsi()), low_half(rax())];
    set(rsi(), PcodeOpcode::IntAdd, terms)
}

/// `call(); esi = 0; edx = 1; ebp = 3; goto next`.
fn before_the_loop(next: i64) -> Vec<Vec<PcodeOp>> {
    vec![
        save_param(),
        call(),
        mov(rsi(), 0),
        mov(rdx(), 1),
        mov(rbp(), 3),
        goto(next),
    ]
}

/// `do { if (ebp != 2) { rax = rdx + 10; edx = 7; } else { rax = rdx + 20;
/// edx = 5; } esi += eax; } while (--ebp != 0); return esi + 1`. Both sums are
/// put where the arms meet, past the write that follows them: only the value
/// `rdx` had at the head of the loop is right there.
#[test]
fn a_sum_read_past_the_next_write_in_a_loop_has_the_value_of_its_pass() {
    let is_two = vec![Varnode::constant(-2, 4), low_half(rbp())];
    let left = low_half(varnode(0x840));
    let compare = vec![op(0, PcodeOpcode::IntAdd, Some(left.clone()), is_two)];
    let pcode = beside_a_call_result(vec![
        (0x1000, vec![1], before_the_loop(0x2000)),
        (
            0x2000,
            vec![2, 3],
            vec![compare, goto_if_zero(left, 0x4000)],
        ),
        (
            0x3000,
            vec![4],
            vec![add_whole(rax(), rdx(), 10), mov(rdx(), 7), goto(0x5000)],
        ),
        (
            0x4000,
            vec![4],
            vec![add_whole(rax(), rdx(), 20), mov(rdx(), 5)],
        ),
        (
            0x5000,
            vec![5, 6],
            vec![
                accumulate(),
                add(rbp(), rbp(), -1),
                goto_if_zero(low_half(rbp()), 0x6000),
            ],
        ),
        (0x5800, vec![1], vec![goto(0x2000)]),
        (0x6000, vec![], vec![add(rax(), rsi(), 1), ret()]),
    ]);
    assert_built_right(&pcode);
}

/// A loop whose head merges `rax` from `other` and from its last block, which
/// branches to either: `last: rax = rdx + 10; edx = [saved]; if (ebp-- == 3)
/// goto other; head: esi += eax; ...; other: rax = rdx + 100; goto head`. The
/// sum of `last` is put at the head, where the next pass has begun: what `rdx`
/// has there is not what `last` read. The test of `ebp` stays in `last`, past
/// the decrement, and does want the value from the head.
#[test]
fn a_sum_put_at_the_head_of_its_loop_is_not_given_the_value_of_the_next_pass() {
    const HEAD_OF_LOOP: usize = 3;
    let flag = varnode(0x940);
    let is_three = vec![low_half(rbp()), Varnode::constant(3, 4)];
    let test = op(0, PcodeOpcode::IntEqual, Some(flag.clone()), is_three);
    let taken = vec![constant(0x5000), flag];
    let last = vec![
        add_whole(rax(), rdx(), 10),
        load(rdx()),
        vec![test],
        add(rbp(), rbp(), -1),
        vec![op(0, PcodeOpcode::CBranch, None, taken)],
    ];
    let pcode = beside_a_call_result(vec![
        (0x1000, vec![4], before_the_loop(0x5000)),
        (0x2000, vec![2, 4], last),
        (
            0x3000,
            vec![3, 5],
            vec![accumulate(), goto_if_zero(low_half(rbp()), 0x6000)],
        ),
        (0x4000, vec![1], vec![goto(0x2000)]),
        (
            0x5000,
            vec![2],
            vec![add_whole(rax(), rdx(), 100), goto(0x3000)],
        ),
        (0x6000, vec![], vec![add(rax(), rsi(), 1), ret()]),
    ]);
    let options = test_options();
    let mut builder = repairing(&pcode, &options, None);
    builder.build_hir("fixture", 0x800).expect("body");
    let repairs = builder.join_web.stale_reads.as_ref();
    let repairs = repairs.expect("the rebuild was not kept");
    let kept_at_the_head: Vec<u64> = (repairs.carriers())
        .filter(|carrier| (carrier.copies.iter()).any(|copy| copy.block == HEAD_OF_LOOP))
        .map(|carrier| builder.register_origins[&carrier.binding.name].0)
        .collect();
    assert_eq!(kept_at_the_head, [rbp().offset]);
}

/// `0 -> 1; 1 -> 2 | 3; 2 -> 4; 3 -> 4; 4 -> 1 | 5`, and reads whose value
/// comes from the merge at 1.
#[test]
fn a_merge_is_entered_again_only_on_a_way_to_where_the_read_counts() {
    let branch = |target| goto_if_zero(saved(), target);
    let pcode = function(vec![
        (0x1000, vec![1], vec![save_param()]),
        (0x2000, vec![2, 3], vec![branch(0x4000)]),
        (0x3000, vec![4], vec![goto(0x5000)]),
        (0x4000, vec![4], vec![call()]),
        (0x5000, vec![1, 5], vec![branch(0x2000)]),
        (0x6000, vec![], vec![ret()]),
    ]);
    let options = test_options();
    let builder = repairing(&pcode, &options, None);
    let reenters = |from, point, along| builder.reenters(1, from, ReadAt { point, along });
    let (early, late) = (HEAD + 1, HEAD + 4);
    // Chosen for the edge from 2: only control coming along it counts.
    assert!(!reenters((2, early), (4, HEAD), None));
    // In 4 for good: the next pass may come through 3 and still read it.
    assert!(reenters((2, early), (4, late), None));
    // At the merge itself, from another block and from its own.
    assert!(reenters((2, early), (1, HEAD), None));
    assert!(reenters((1, late), (1, HEAD), None));
    // Later in the same block, or before the merge comes again.
    assert!(!reenters((2, early), (2, late), None));
    assert!(!reenters((1, early), (4, late), None));
    // Every way from the merge to 5 reads it anew in 4.
    assert!(!reenters((4, early), (5, late), None));
    // On the way out of 2, whatever block states it.
    assert!(!reenters((2, early), (4, late), Some(2)));
}
