//! Where a new variable gets a merged value, and which selects need one
//! (`select_carriers.rs`, `inline_selects.rs`).
use super::merge_selects::MergeSelect;
use super::split_joins::{CopyPlace, LoweredBodies};
use super::*;
use crate::midend::builder::materialize::test_support::{
    block_at, constant, op, pcode_function, test_options, varnode,
};

const INT: NirType = NirType::Int {
    bits: 32,
    signed: false,
};

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.into())
}

/// `name = value`, lowered from the instruction at `address`.
fn assign(address: u64, name: &str, value: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: StmtOrigin::at(address),
        lhs: PreHirLValue::Var(name.into()),
        rhs: value,
    }
}

fn merged() -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        size: 4,
        ..varnode(0x30)
    }
}

/// A write of the merged register, or of an unrelated one, at `address`.
fn write(address: u64, output: Varnode) -> PcodeOp {
    let mut op = op(0, PcodeOpcode::Copy, Some(output), vec![varnode(0x900)]);
    op.address = address;
    op
}

fn jump(opcode: PcodeOpcode, target: i64) -> PcodeOp {
    op(0, opcode, None, vec![constant(target), varnode(0x920)])
}

/// `0: branch to 1 or 2; 1: goes on to 2; 2: the merge, goes on to 3`. Blocks 0 and 1 write the merged register at `0x1000` and
/// `0x2004`, among other instructions.
fn diamond() -> PcodeFunction {
    let other = || varnode(0x910);
    let codes = [
        vec![write(0x1000, merged()), jump(PcodeOpcode::CBranch, 0x3000)],
        vec![
            write(0x2000, other()),
            write(0x2004, merged()),
            write(0x2008, other()),
        ],
        vec![],
        vec![],
    ];
    let successors = [vec![1, 2], vec![2], vec![3], vec![]];
    let blocks = (0..)
        .zip(codes)
        .zip(successors)
        .map(|((index, ops), next)| {
            let mut block = block_at(0x1000 * (u64::from(index) + 1), index, ops);
            block.successors = next;
            block
        });
    pcode_function(blocks.collect())
}

/// `cond ? p : q`, where block 0 brings `p` and block 1 brings `q`.
fn select(q: PreHirExpr) -> MergeSelect {
    MergeSelect {
        name: String::new(),
        storage: merged(),
        branch: 0,
        incoming: vec![(0, var("p")), (1, q.clone())],
        select: PreHirExpr::Select {
            cond: Box::new(var("cond")),
            then_expr: Box::new(var("p")),
            else_expr: Box::new(q),
            ty: INT,
        },
    }
}

fn declare(builder: &mut PreviewBuilder<'_>, names: &[&str]) {
    for name in names {
        let binding = PreHirBinding {
            name: (*name).into(),
            ty: INT,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        };
        builder.temps.insert((*name).into(), binding);
    }
}

fn bodies(blocks: [Vec<PreHirStmt>; 4]) -> LoweredBodies {
    blocks.into_iter().map(Into::into).collect()
}

/// Block 1 with the copies of the carrier of `select(q)` in it, and that
/// carrier's name; `body` is what the block was lowered to.
fn arm_with_copies(
    q: PreHirExpr,
    body: Vec<PreHirStmt>,
    emitted_as: Option<&str>,
) -> Option<(String, Vec<PreHirStmt>)> {
    let pcode = diamond();
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    declare(&mut builder, &["p", "q", "r"]);
    if let Some(name) = emitted_as {
        let key = MaterializedVarnodeKey::new(&merged(), &pcode.blocks[1].ops[1]);
        builder.materialized_vns.insert(key, name.into());
    }
    let mut names = builder.carrier_names();
    let mut arm = body.clone();
    let bodies = bodies([vec![], body, vec![], vec![]]);
    let carrier = builder.carrier_of(&[&select(q)], &mut names, &bodies)?;
    builder.join_web.edge_copies = std::rc::Rc::new(carrier.copies);
    builder.append_split_join_copies(1, &mut arm);
    Some((carrier.binding.name, arm))
}

/// The copy of a carrier, which no instruction made.
fn copy(name: &str, value: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.into()),
        rhs: value,
    }
}

#[test]
fn a_value_that_lasts_is_copied_at_the_end_of_its_edge() {
    let body = vec![assign(0x2008, "r", var("q"))];
    let (name, arm) = arm_with_copies(var("q"), body.clone(), None).expect("carried");
    assert_eq!(arm, [body[0].clone(), copy(&name, var("q"))]);
}

#[test]
fn a_value_that_does_not_last_is_copied_where_it_was_written() {
    let before = assign(0x2000, "q", var("p"));
    let after = assign(0x2008, "q", var("r"));
    let body = vec![before.clone(), after.clone()];
    let (name, arm) = arm_with_copies(var("q"), body, None).expect("carried");
    assert_eq!(arm, [before, copy(&name, var("q")), after]);
}

#[test]
fn a_call_is_not_repeated_on_an_edge() {
    let value = PreHirExpr::Call {
        origin: None,
        target: "f".into(),
        args: vec![],
        ty: INT,
    };
    assert_eq!(arm_with_copies(value.clone(), vec![], None), None);
    // Its result may be read again.
    let made = assign(0x2004, "q", value.clone());
    let (name, arm) = arm_with_copies(value, vec![made.clone()], Some("q")).expect("carried");
    assert_eq!(arm, [made, copy(&name, var("q"))]);
}

/// Both ways into the merge's predecessor wrote the register.
#[test]
fn each_of_several_writes_is_copied_after_its_own_statement() {
    let mut pcode = diamond();
    // 0 -> 1 -> 3 and 0 -> 2 -> 3, where 2 falls through to 3 as well.
    pcode.blocks[0].ops[0].output = Some(varnode(0x910));
    pcode.blocks[2].ops = vec![write(0x3000, merged())];
    let skip = jump(PcodeOpcode::Branch, 0x4000);
    pcode.blocks[1].ops.push(skip);
    pcode.blocks[1].successors = vec![3];
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    declare(&mut builder, &["p", "q", "r"]);
    for (block, op, name) in [(1, 1, "q"), (2, 0, "r")] {
        let key = MaterializedVarnodeKey::new(&merged(), &pcode.blocks[block].ops[op]);
        builder.materialized_vns.insert(key, name.into());
    }
    let bodies = bodies([
        vec![],
        vec![assign(0x2004, "q", var("p"))],
        vec![assign(0x3000, "r", var("p"))],
        vec![],
    ]);
    let mut select = select(var("q"));
    select.incoming = vec![(3, var("q"))];
    let mut names = builder.carrier_names();
    let carrier = builder.carrier_of(&[&select], &mut names, &bodies);
    let copies = carrier.expect("both writes are named").copies;
    let mut places: Vec<_> = (copies.into_iter())
        .map(|copy| (copy.block, copy.place, copy.value))
        .collect();
    places.sort_by_key(|(block, ..)| *block);
    let after = |name: &str| CopyPlace::After(name.into());
    assert_eq!(
        places,
        [(1, after("q"), var("q")), (2, after("r"), var("r"))]
    );
}

/// Whether the select is replaced, given what blocks 1, 2 and 3 were lowered to.
fn is_replaced(arm: Vec<PreHirStmt>, merge: Vec<PreHirStmt>, last: Vec<PreHirStmt>) -> bool {
    let pcode = diamond();
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    declare(&mut builder, &["p", "q", "r", "cond"]);
    let value = builder.inline_select_value(2, select(var("q")));
    assert_eq!(value, select(var("q")).select);
    let bodies = bodies([vec![], arm, merge, last]);
    let mut names = builder.carrier_names();
    let repairs = builder.plan_inline_repairs(&mut names, &bodies, &[None, None, None, None]);
    !repairs.is_empty()
}

#[test]
fn a_select_is_replaced_where_what_it_reads_has_changed() {
    let read = || assign(0x3004, "x", select(var("q")).select);
    let overwrite = |name| assign(0x3000, name, var("r"));
    assert!(!is_replaced(vec![], vec![read()], vec![]));
    assert!(is_replaced(
        vec![assign(0x2008, "cond", var("r"))],
        vec![read()],
        vec![]
    ));
    assert!(is_replaced(vec![], vec![overwrite("p"), read()], vec![]));
    // After the read it no longer matters, unless the read is further on.
    assert!(!is_replaced(vec![], vec![read(), overwrite("p")], vec![]));
    assert!(is_replaced(vec![], vec![overwrite("p")], vec![read()]));
    // Nothing reads it.
    assert!(!is_replaced(
        vec![assign(0x2008, "cond", var("r"))],
        vec![],
        vec![]
    ));
}

#[test]
fn a_stack_variable_may_change_in_a_call() {
    let pcode = diamond();
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let slot = StackSlot {
        id: Default::default(),
        name: "local_8".into(),
        ty: INT,
        origin: NirBindingOrigin::Temp,
        base: StackBase::Rsp,
    };
    builder.locals.insert(-8, slot);
    let call = PreHirExpr::Call {
        origin: None,
        target: "f".into(),
        args: vec![],
        ty: INT,
    };
    let calls = [PreHirStmt::Expr(call, Default::default())];
    assert!(builder.may_change(&var("local_8"), &calls));
    assert!(!builder.may_change(&var("p"), &calls));
    let address = PreHirExpr::AddressOfLocal("local_8".into());
    assert!(!builder.may_change(&address, &calls));
    // What is read through an address may be a stack variable.
    let load = PreHirExpr::Load {
        ptr: Box::new(var("p")),
        ty: INT,
    };
    assert!(builder.may_change(&load, &[assign(0x2000, "local_8", var("q"))]));
    assert!(!builder.may_change(&load, &[assign(0x2000, "r", var("q"))]));
}

/// The name of the low half of a register answers a read of all of it only
/// where every write that reaches the merge cleared the rest.
#[test]
fn a_low_half_is_the_register_only_where_the_rest_is_zero() {
    let whole = Varnode {
        size: 8,
        ..merged()
    };
    let low = VarnodeKey::from(&merged());
    let answers = |arm: PcodeOp| {
        let mut pcode = diamond();
        let zero = vec![Varnode::constant(0, 8)];
        let clear = op(0, PcodeOpcode::Copy, Some(whole.clone()), zero);
        pcode.blocks[0].ops[0] = clear;
        pcode.blocks[1].ops = vec![arm];
        let options = MlilPreviewOptions {
            is_64bit: true,
            ..test_options()
        };
        PreviewBuilder::new(&pcode, &options, None).merge_binding_answers(2, &low, &whole)
    };
    let extend = vec![merged()];
    assert!(answers(op(
        0,
        PcodeOpcode::IntZExt,
        Some(whole.clone()),
        extend
    )));
    assert!(answers(op(
        0,
        PcodeOpcode::Copy,
        Some(merged()),
        vec![varnode(0x900)]
    )));
    assert!(!answers(op(
        0,
        PcodeOpcode::Copy,
        Some(whole.clone()),
        vec![varnode(0x900)]
    )));
}

/// Block 0 assigns the variable again on the way from the merge to the read.
#[test]
fn a_select_read_after_its_edges_run_again_stays() {
    let read = assign(0x2000, "x", select(var("q")).select);
    let overwrite = assign(0x2008, "cond", var("r"));
    assert!(!is_replaced(vec![read, overwrite], vec![], vec![]));
}

/// `and ecx, 7` is two writes, of `ecx` and of all of `rcx`, both emitted under
/// the name of the register.
fn two_writes_of_one_instruction(rename: bool) -> Option<Vec<PreHirStmt>> {
    let mut pcode = diamond();
    pcode.blocks[1].ops = vec![write(0x2004, varnode(0x910)), write(0x2004, merged())];
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    declare(&mut builder, &["p", "r"]);
    if rename {
        declare(&mut builder, &["signed_q"]);
        (builder.join_web.renamed_temps).insert("q".into(), "signed_q".into());
    }
    for op in &pcode.blocks[1].ops {
        let output = op.output.as_ref().expect("a write");
        let key = MaterializedVarnodeKey::new(output, op);
        builder.materialized_vns.insert(key, "q".into());
    }
    let mut arm = vec![assign(0x2004, "q", var("p")), assign(0x2004, "q", var("q"))];
    let bodies = bodies([vec![], arm.clone(), vec![], vec![]]);
    let mut names = builder.carrier_names();
    let value = PreHirExpr::Cast {
        ty: INT,
        expr: Box::new(var("q")),
    };
    let carrier = builder.carrier_of(&[&select(value)], &mut names, &bodies)?;
    let name = carrier.binding.name.clone();
    builder.join_web.edge_copies = std::rc::Rc::new(carrier.copies);
    builder.append_split_join_copies(1, &mut arm);
    assert_eq!(arm.pop(), Some(copy(&name, var("q"))));
    Some(arm)
}

/// Which of the two statements is the write is not known without the variable.
#[test]
fn a_copy_is_not_placed_among_statements_of_the_same_instruction() {
    assert_eq!(two_writes_of_one_instruction(false), None);
}

/// A variable that turned out to be signed is renamed after the lowering.
#[test]
fn a_renamed_variable_is_still_the_one_the_write_was_emitted_under() {
    let arm = two_writes_of_one_instruction(true).expect("carried");
    assert_eq!(arm.len(), 2);
}
