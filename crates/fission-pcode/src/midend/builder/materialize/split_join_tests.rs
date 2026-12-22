//! A join's reader sees the value of the edge it was entered by, whichever
//! variable the write on that edge was emitted under (`split_joins.rs`).
//!
//! Every fixture merges the return register in a function with a call, which
//! the scalar-SSA emission plan declines. An emitted body is run against the
//! original p-code; a variable read before it is assigned fails the run.
use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, register};
use super::*;
use crate::midend::builder::materialize::test_support::{
    block_at, constant, op, pcode_function, test_options, varnode,
};

/// A register calls preserve, for what must outlive them.
const SAVED_REG: u64 = 0x18;

fn rax() -> Varnode {
    register(0)
}

fn copy(seq: u32, to: Varnode, from: Varnode) -> PcodeOp {
    op(seq, PcodeOpcode::Copy, Some(to), vec![from])
}

fn low_half(whole: Varnode) -> Varnode {
    Varnode { size: 4, ..whole }
}

/// `eax = eax + 1`, as x86-64 lifts it: a 32-bit write, then its zero
/// extension over the whole register.
fn increment_eax(seq: u32) -> [PcodeOp; 2] {
    let eax = low_half(rax());
    let terms = vec![eax.clone(), Varnode::constant(1, 4)];
    [
        op(seq, PcodeOpcode::IntAdd, Some(eax.clone()), terms),
        op(seq + 1, PcodeOpcode::IntZExt, Some(rax()), vec![eax]),
    ]
}

/// `eax = [address]`. A load is not repeated at the join, so its value has to
/// arrive there in a variable.
fn load_eax(seq: u32, address: Varnode) -> [PcodeOp; 3] {
    let eax = low_half(rax());
    let read = low_half(varnode(0x800 + 8 * u64::from(seq)));
    let from = vec![constant(3), address];
    [
        op(seq, PcodeOpcode::Load, Some(read.clone()), from),
        copy(seq + 1, eax.clone(), read),
        op(seq + 2, PcodeOpcode::IntZExt, Some(rax()), vec![eax]),
    ]
}

/// The statements of several instructions as one block.
fn seq(parts: &[&[PcodeOp]]) -> Vec<PcodeOp> {
    parts.concat()
}

fn call(seq: u32) -> PcodeOp {
    op(seq, PcodeOpcode::Call, None, vec![constant(0x9000)])
}

fn goto(seq: u32, target: i64) -> PcodeOp {
    op(seq, PcodeOpcode::Branch, None, vec![constant(target)])
}

/// `if (left == right) goto target`, falling through otherwise.
fn branch_if_equal(seq: u32, left: Varnode, right: i64, target: i64) -> [PcodeOp; 2] {
    let cond = varnode(0x900 + u64::from(seq));
    let size = left.size;
    let test = vec![left, Varnode::constant(right, size)];
    [
        op(seq, PcodeOpcode::IntEqual, Some(cond.clone()), test),
        op(
            seq + 1,
            PcodeOpcode::CBranch,
            None,
            vec![constant(target), cond],
        ),
    ]
}

fn blk(
    index: u32,
    start: u64,
    successors: Vec<u32>,
    ops: Vec<PcodeOp>,
) -> crate::pcode::PcodeBasicBlock {
    let mut block = block_at(start, index, ops);
    block.successors = successors;
    block
}

fn assert_lowers_to_its_pcode(pcode: &PcodeFunction) {
    let options = test_options();
    let mut builder = PreviewBuilder::new(pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x1000).expect("lowers");
    assert!(
        builder.ssa_emission.bindings.is_empty(),
        "the plan must not own the join: {:?}",
        builder.ssa_emission.bindings
    );
    assert_body_matches_pcode(pcode, &hir.body);
}

/// `eax = eax + 1; return`: the reader every fixture joins at.
fn reader(seq_num: u32) -> Vec<PcodeOp> {
    seq(&[
        &increment_eax(seq_num),
        &[op(seq_num + 2, PcodeOpcode::Return, None, vec![rax()])],
    ])
}

/// `eax = [rcx]; if (eax == 0) { eax = call(); if (eax != 0) return eax;
/// eax = [rcx]; } return eax + 1`.
#[test]
fn a_write_lowered_before_the_join_had_a_name_still_reaches_it() {
    let saved = register(SAVED_REG);
    let entry = seq(&[
        &[copy(0, saved.clone(), register(PARAM_REG))],
        &load_eax(1, saved.clone()),
        &branch_if_equal(4, low_half(rax()), 0, 0x3000),
    ]);
    let join = seq(&[&increment_eax(6), &[goto(8, 0x4000)]]);
    let arm = seq(&[&[call(9)], &branch_if_equal(10, low_half(rax()), 0, 0x5000)]);
    let ret = op(12, PcodeOpcode::Return, None, vec![varnode(0x908)]);
    let reload = seq(&[&load_eax(13, saved), &[goto(16, 0x2000)]]);
    assert_lowers_to_its_pcode(&pcode_function(vec![
        blk(0, 0x1000, vec![1, 2], entry),
        blk(1, 0x2000, vec![3], join),
        blk(2, 0x3000, vec![3, 4], arm),
        blk(3, 0x4000, vec![], vec![ret]),
        blk(4, 0x5000, vec![1], reload),
    ]));
}

/// The copies that would give a variable no statement assigns (or `join`) the
/// value of `rax` on the edge leaving `pred`, as `(block, source name)`.
fn edge_copies(pcode: &PcodeFunction, pred: usize, join: &str) -> Option<Vec<(usize, String)>> {
    edge_copies_with(pcode, pred, join, &[])
}

/// [`edge_copies`] with `zeroed`, pairs of a block and a variable, assigned
/// zero at the end of the block's statements.
fn edge_copies_with(
    pcode: &PcodeFunction,
    pred: usize,
    join: &str,
    zeroed: &[(usize, &str)],
) -> Option<Vec<(usize, String)>> {
    let options = test_options();
    let mut builder = PreviewBuilder::new(pcode, &options, None);
    builder.build_hir("fixture", 0x1000).expect("lowers");
    let mut bodies = builder.lowered_bodies().expect("every block lowers");
    for &(block, name) in zeroed {
        std::rc::Rc::make_mut(&mut bodies[block]).push(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.into()),
            rhs: PreHirExpr::Const(0, type_from_size(8, false)),
        });
    }
    let copies = builder.missing_edge_copies(pred, &rax(), join, &bodies)?;
    let named = copies.into_iter().map(|(block, value)| match value {
        PreHirExpr::Var(name) => (block, name),
        other => panic!("a whole register is copied as it is: {other:?}"),
    });
    Some(named.collect())
}

/// `if (rcx == 1) eax = [rcx]; else eax = call();` meeting in block 3, which
/// writes nothing before it branches.
fn two_writes_behind_a_forwarding_block() -> PcodeFunction {
    let saved = register(SAVED_REG);
    let entry = seq(&[
        &[copy(0, saved.clone(), register(PARAM_REG))],
        &branch_if_equal(1, saved.clone(), 1, 0x3000),
    ]);
    let left = seq(&[&load_eax(3, saved.clone()), &[goto(6, 0x4000)]]);
    let forward = branch_if_equal(8, saved, 0, 0x6000).to_vec();
    let ret = |at| op(at, PcodeOpcode::Return, None, vec![rax()]);
    // Reads all of the register, so the call's variable is as wide as it.
    let sum = vec![rax(), constant(1)];
    let add = op(11, PcodeOpcode::IntAdd, Some(rax()), sum);
    pcode_function(vec![
        blk(0, 0x1000, vec![1, 2], entry),
        blk(1, 0x2000, vec![3], left),
        blk(2, 0x3000, vec![3], vec![call(7)]),
        blk(3, 0x4000, vec![4, 5], forward),
        blk(4, 0x5000, vec![], vec![ret(10)]),
        blk(5, 0x6000, vec![], vec![add, ret(13)]),
    ])
}

/// No single variable holds the value at the end of the forwarding block, so
/// each write, the call's included, is copied where it is made.
#[test]
fn every_write_behind_a_forwarding_block_is_copied_where_it_is_made() {
    let copies = edge_copies(&two_writes_behind_a_forwarding_block(), 3, "joined")
        .expect("both writes are named");
    let blocks: Vec<usize> = copies.iter().map(|(block, _)| *block).collect();
    assert_eq!(blocks, [1, 2], "{copies:?}");
}

/// The entry block brings whatever the caller left in the register.
#[test]
fn an_edge_that_can_bring_the_entry_value_gets_no_copy() {
    let pcode = two_writes_behind_a_forwarding_block();
    assert_eq!(edge_copies(&pcode, 0, "joined"), None);
}

/// A variable some path to the copy has assigned may hold a value a later
/// read needs: `rbx` is assigned in the entry block.
#[test]
fn a_name_that_is_already_assigned_is_not_overwritten() {
    let pcode = two_writes_behind_a_forwarding_block();
    assert_eq!(edge_copies(&pcode, 3, "rbx"), None);
}

/// One write reaches the edge. Its copy stands on the edge while its variable
/// still holds it there, and where it is made otherwise.
#[test]
fn a_variable_reassigned_on_the_way_is_copied_where_it_is_written() {
    let saved = register(SAVED_REG);
    let entry = seq(&[
        &[copy(0, saved.clone(), register(PARAM_REG))],
        &load_eax(1, saved.clone()),
        &branch_if_equal(4, saved, 0, 0x3000),
    ]);
    let pcode = pcode_function(vec![
        blk(0, 0x1000, vec![1, 2], entry),
        blk(1, 0x2000, vec![2], vec![goto(6, 0x3000)]),
        blk(2, 0x3000, vec![], reader(7)),
    ]);
    let on_the_edge = edge_copies(&pcode, 1, "joined").expect("the write is named");
    let [(1, source)] = on_the_edge.as_slice() else {
        panic!("one copy at the end of the edge's block: {on_the_edge:?}");
    };
    assert_eq!(
        edge_copies_with(&pcode, 1, "joined", &[(1, source)]),
        Some(vec![(0, source.clone())])
    );
    // Reassigned in the write's own block, the value is in no variable.
    assert_eq!(edge_copies_with(&pcode, 1, "joined", &[(0, source)]), None);
}
