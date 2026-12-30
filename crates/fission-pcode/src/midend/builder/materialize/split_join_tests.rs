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
use crate::midend::builder::split_joins::JoinRead;

pub(super) fn rax() -> Varnode {
    register(0)
}

/// A register calls preserve, for what must outlive them.
pub(super) fn saved() -> Varnode {
    register(0x18)
}

pub(super) fn low_half(whole: Varnode) -> Varnode {
    Varnode { size: 4, ..whole }
}

// ---- instructions; `function` numbers their operations --------------------

fn effect(opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Vec<PcodeOp> {
    vec![op(0, opcode, None, inputs)]
}

pub(super) fn save_param() -> Vec<PcodeOp> {
    let from = vec![register(PARAM_REG)];
    vec![op(0, PcodeOpcode::Copy, Some(saved()), from)]
}

pub(super) fn call() -> Vec<PcodeOp> {
    effect(PcodeOpcode::Call, vec![constant(0x9000)])
}

pub(super) fn ret() -> Vec<PcodeOp> {
    // As lifted: the operand is the return address, not the value.
    effect(PcodeOpcode::Return, vec![varnode(0x908)])
}

pub(super) fn goto(target: i64) -> Vec<PcodeOp> {
    effect(PcodeOpcode::Branch, vec![constant(target)])
}

/// `if (left == 0) goto target`, falling through otherwise.
pub(super) fn goto_if_zero(left: Varnode, target: i64) -> Vec<PcodeOp> {
    let cond = varnode(0x900);
    let test = vec![left.clone(), Varnode::constant(0, left.size)];
    let taken = vec![constant(target), cond.clone()];
    vec![
        op(0, PcodeOpcode::IntEqual, Some(cond), test),
        op(0, PcodeOpcode::CBranch, None, taken),
    ]
}

/// `eax = eax + 1`, as x86-64 lifts it: a 32-bit write, then its zero
/// extension over the whole register.
fn increment_eax() -> Vec<PcodeOp> {
    let eax = low_half(rax());
    let terms = vec![eax.clone(), Varnode::constant(1, 4)];
    vec![
        op(0, PcodeOpcode::IntAdd, Some(eax.clone()), terms),
        op(0, PcodeOpcode::IntZExt, Some(rax()), vec![eax]),
    ]
}

/// `eax = [saved]`. A load is not repeated at the join, so its value has to
/// arrive there in a variable.
fn load_eax() -> Vec<PcodeOp> {
    let (eax, read) = (low_half(rax()), low_half(varnode(0x800)));
    let from = vec![constant(3), saved()];
    vec![
        op(0, PcodeOpcode::Load, Some(read.clone()), from),
        op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![read]),
        op(0, PcodeOpcode::IntZExt, Some(rax()), vec![eax]),
    ]
}

/// Address, successors and instructions of a block.
pub(super) type Block = (u64, Vec<u32>, Vec<Vec<PcodeOp>>);

pub(super) fn function(blocks: Vec<Block>) -> PcodeFunction {
    let mut seq = 0..;
    let blocks = (0..).zip(blocks).map(|(index, (start, successors, code))| {
        let ops = code.concat().into_iter().zip(&mut seq);
        let ops = ops.map(|(o, seq)| op(seq, o.opcode, o.output, o.inputs));
        let mut block = block_at(start, index, ops.collect());
        block.successors = successors;
        block
    });
    pcode_function(blocks.collect())
}

// ---- the emitted body -----------------------------------------------------

/// `eax = [rcx]; if (eax == 0) { eax = call(); if (eax != 0) return eax;
/// eax = [rcx]; } return eax + 1`. The write in block 4 is lowered before the
/// join has a name, so the function is rebuilt with a copy.
pub(super) fn a_join_named_after_one_of_its_writes() -> PcodeFunction {
    let eax = || low_half(rax());
    let entry = vec![save_param(), load_eax(), goto_if_zero(eax(), 0x3000)];
    function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![3], vec![increment_eax(), goto(0x4000)]),
        (
            0x3000,
            vec![3, 4],
            vec![call(), goto_if_zero(eax(), 0x5000)],
        ),
        (0x4000, vec![], vec![ret()]),
        (0x5000, vec![1], vec![load_eax(), goto(0x2000)]),
    ])
}

#[test]
fn a_write_lowered_before_the_join_had_a_name_still_reaches_it() {
    let pcode = a_join_named_after_one_of_its_writes();
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x1000).expect("lowers");
    assert!(
        builder.ssa_emission.bindings.is_empty(),
        "the plan must not own the join: {:?}",
        builder.ssa_emission.bindings
    );
    assert_body_matches_pcode(&pcode, &hir.body);
}

// ---- where the copies stand -----------------------------------------------

/// The copies that would give the variable of `edge` the value of `rax` when
/// its block is left, as `(block, source name)`. `zeroed` lists variables
/// assigned zero at the end of a block's statements.
fn edge_copies(
    pcode: &PcodeFunction,
    edge: (usize, &str),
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
    let (pred, name) = edge;
    let join = JoinRead {
        block: usize::MAX,
        storage: rax(),
        name: name.into(),
    };
    let copies = builder.missing_edge_copies(pred, &join, &bodies)?;
    let named = copies.into_iter().map(|(block, value)| match value {
        PreHirExpr::Var(name) => (block, name),
        other => panic!("a whole register is copied as it is: {other:?}"),
    });
    Some(named.collect())
}

/// `if (rcx != 0) eax = [rcx]; else eax = call();` meeting in block 3, which
/// writes nothing before it branches.
fn two_writes_behind_a_forwarding_block() -> PcodeFunction {
    // Reads all of the register, so the call's variable is as wide as it.
    let sum = vec![rax(), constant(1)];
    let add = vec![op(0, PcodeOpcode::IntAdd, Some(rax()), sum)];
    let entry = vec![save_param(), goto_if_zero(saved(), 0x3000)];
    function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![3], vec![load_eax(), goto(0x4000)]),
        (0x3000, vec![3], vec![call()]),
        (0x4000, vec![4, 5], vec![goto_if_zero(saved(), 0x6000)]),
        (0x5000, vec![], vec![ret()]),
        (0x6000, vec![], vec![add, ret()]),
    ])
}

/// No single variable holds the value at the end of the forwarding block, so
/// each write, the call's included, is copied where it is made.
#[test]
fn every_write_behind_a_forwarding_block_is_copied_where_it_is_made() {
    let pcode = two_writes_behind_a_forwarding_block();
    let copies = edge_copies(&pcode, (3, "joined"), &[]).expect("both writes are named");
    let blocks: Vec<usize> = copies.iter().map(|(block, _)| *block).collect();
    assert_eq!(blocks, [1, 2], "{copies:?}");
}

/// The entry block brings whatever the caller left in the register.
#[test]
fn an_edge_that_can_bring_the_entry_value_gets_no_copy() {
    let pcode = two_writes_behind_a_forwarding_block();
    assert_eq!(edge_copies(&pcode, (0, "joined"), &[]), None);
}

/// A variable some path to the copy has assigned may hold a value a later
/// read needs.
#[test]
fn a_name_that_is_already_assigned_is_not_overwritten() {
    let pcode = two_writes_behind_a_forwarding_block();
    let assigned_at_entry = [(0, "joined")];
    assert_eq!(edge_copies(&pcode, (3, "joined"), &assigned_at_entry), None);
}

/// The copies planned for the variable `joined`, read for each `(block,
/// storage)`, as the blocks they end.
fn copies_of_joined(pcode: &PcodeFunction, reads: &[(usize, Varnode)]) -> Option<Vec<usize>> {
    let options = test_options();
    let mut builder = PreviewBuilder::new(pcode, &options, None);
    builder.build_hir("fixture", 0x1000).expect("lowers");
    let bodies = builder.lowered_bodies().expect("every block lowers");
    let joins: Vec<JoinRead> = reads
        .iter()
        .map(|(block, storage)| JoinRead {
            block: *block,
            storage: storage.clone(),
            name: "joined".into(),
        })
        .collect();
    let copies = builder.copies_of_name(&joins, &bodies)?;
    Some(copies.iter().map(|copy| copy.block).collect())
}

/// `if (rcx != 0) eax = [rcx];` meeting in block 2, which the entry also
/// reaches with whatever the caller left in the register.
fn one_edge_without_a_value() -> PcodeFunction {
    let entry = vec![save_param(), goto_if_zero(saved(), 0x3000)];
    function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![2], vec![load_eax(), goto(0x3000)]),
        (0x3000, vec![], vec![ret()]),
    ])
}

/// One edge has a copy to give, the other none. A copy on the first alone
/// would make the name look like the owner of the join.
#[test]
fn a_join_gets_a_copy_on_every_edge_or_on_none() {
    let pcode = one_edge_without_a_value();
    assert!(edge_copies(&pcode, (1, "joined"), &[]).is_some());
    assert_eq!(edge_copies(&pcode, (0, "joined"), &[]), None);
    assert_eq!(copies_of_joined(&pcode, &[(2, rax())]), None);
}

/// The same holds between the joins that read one name.
#[test]
fn a_name_gets_copies_for_all_its_joins_or_for_none() {
    let pcode = two_writes_behind_a_forwarding_block();
    let complete = (4, rax());
    let planned = copies_of_joined(&pcode, std::slice::from_ref(&complete));
    assert_eq!(planned, Some(vec![1, 2]));
    // Block 1 is entered from the entry only, before anything is written.
    let incomplete = (1, rax());
    assert_eq!(
        copies_of_joined(&pcode, &[complete.clone(), incomplete]),
        None
    );
    // The function's entry is an edge without a value.
    assert_eq!(copies_of_joined(&pcode, &[complete, (0, rax())]), None);
}

/// Copies for two storages under one name could overwrite each other.
#[test]
fn a_name_read_for_two_storages_gets_no_copy() {
    let pcode = two_writes_behind_a_forwarding_block();
    let joins = [(4, rax()), (4, saved())];
    for join in &joins {
        assert!(copies_of_joined(&pcode, std::slice::from_ref(join)).is_some());
    }
    assert_eq!(copies_of_joined(&pcode, &joins), None);
}

/// `if (rcx != 0) { r = [rcx]; after } else r = [rcx];` meeting in block 3,
/// which reads `r`, the register `into`.
fn loaded_on_both_edges(into: &Varnode, after: Vec<PcodeOp>) -> PcodeFunction {
    let load = || {
        let read = low_half(varnode(0x800));
        vec![
            op(
                0,
                PcodeOpcode::Load,
                Some(read.clone()),
                vec![constant(3), saved()],
            ),
            op(0, PcodeOpcode::IntZExt, Some(into.clone()), vec![read]),
        ]
    };
    let sum = vec![into.clone(), constant(1)];
    let add = vec![op(0, PcodeOpcode::IntAdd, Some(rax()), sum)];
    let entry = vec![save_param(), goto_if_zero(saved(), 0x3000)];
    function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![3], vec![load(), after, goto(0x4000)]),
        (0x3000, vec![3], vec![load()]),
        (0x4000, vec![], vec![add, ret()]),
    ])
}

/// After a call, a register that calls do not preserve is not the variable it
/// was loaded into.
#[test]
fn a_value_a_call_may_have_replaced_gets_no_copy() {
    let scratch = register(0x10);
    let planned = |after| {
        let pcode = loaded_on_both_edges(&scratch, after);
        copies_of_joined(&pcode, &[(3, scratch.clone())])
    };
    assert_eq!(planned(Vec::new()), Some(vec![1, 2]));
    assert_eq!(planned(call()), None);
}

/// A write of one byte leaves a value that no variable holds.
#[test]
fn a_value_changed_in_part_gets_no_copy() {
    let low_byte = Varnode { size: 1, ..rax() };
    let write = op(
        0,
        PcodeOpcode::Copy,
        Some(low_byte),
        vec![Varnode::constant(1, 1)],
    );
    let planned = |after| {
        let pcode = loaded_on_both_edges(&rax(), after);
        copies_of_joined(&pcode, &[(3, rax())])
    };
    assert_eq!(planned(Vec::new()), Some(vec![1, 2]));
    assert_eq!(planned(vec![write]), None);
}

/// A second lowering that changed anything but the copies is dropped.
#[test]
fn a_rebuild_is_the_first_lowering_and_the_copies() {
    let pcode = one_edge_without_a_value();
    let options = test_options();
    let mut first = PreviewBuilder::new(&pcode, &options, None);
    first.build_hir("fixture", 0x1000).expect("lowers");
    let bodies = first.lowered_bodies().expect("every block lowers");
    let mut second = first.clone();
    assert!(first.is_first_lowering_plus_copies(&second));
    let mut changed = bodies[1].as_ref().clone();
    changed.pop().expect("the block loads a value");
    second
        .lowered_block_stmts_cache
        .insert(1, std::rc::Rc::new(changed));
    assert!(!first.is_first_lowering_plus_copies(&second));
}

/// One write reaches the edge. Its copy stands on the edge while its variable
/// still holds it there, and where it is made otherwise.
#[test]
fn a_variable_reassigned_on_the_way_is_copied_where_it_is_written() {
    let entry = vec![save_param(), load_eax(), goto_if_zero(saved(), 0x3000)];
    let pcode = function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![2], vec![goto(0x3000)]),
        (0x3000, vec![], vec![increment_eax(), ret()]),
    ]);
    let edge = (1, "joined");
    let on_the_edge = edge_copies(&pcode, edge, &[]).expect("the write is named");
    let [(1, source)] = on_the_edge.as_slice() else {
        panic!("one copy at the end of the edge's block: {on_the_edge:?}");
    };
    let where_it_is_made = Some(vec![(0, source.clone())]);
    assert_eq!(edge_copies(&pcode, edge, &[(1, source)]), where_it_is_made);
    // Reassigned in the write's own block, the value is in no variable.
    assert_eq!(edge_copies(&pcode, edge, &[(0, source)]), None);
}
