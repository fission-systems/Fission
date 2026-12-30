//! FCS on a builder in the state production uses: after the prelude
//! (heritage, call-result priming, SSA emission plan, join-web plan), not the
//! bare `PreviewBuilder::new` state, which no production path runs a
//! structuring driver in. RFC T-11b, T-12 and T-14 (the mechanical part: no
//! `fission_cli verify` is involved, see the module doc of `fcs::host`).
//!
//! The fixture is a return-join diamond `rax = (rcx == 1) ? 9 : 7; return rax`
//! whose arms define the return register differently. Each FCS body is run by
//! an interpreter of the emitted statements and compared with an interpreter
//! of the original p-code; the two share no code.

use std::collections::BTreeMap;
use std::rc::Rc;

use super::*;
use crate::midend::builder::materialize::test_support::{
    block_at, constant, in_forced_fcs_run, op, pcode_function, test_options, varnode,
};
use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
use fission_midend_structuring::collapse_driver::structure_by_match_fold;
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, HostPlan, preview_by_fcs, structure_by_fcs,
    structure_by_fcs_detailed,
};
use fission_midend_structuring::fcs::{Decline, Region};

pub(super) fn register(offset: u64) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

/// The register `rcx` is read from in the accepted variant (an ABI parameter).
pub(super) const PARAM_REG: u64 = 0x08;

/// The part of `build_hir_pass_with_checkpoint` that precedes structuring.
fn run_prelude(builder: &mut PreviewBuilder) {
    builder.run_incremental_heritage().expect("heritage");
    builder.prime_call_result_bindings();
    builder.prepare_ssa_emission();
    assert!(builder.prepare_join_web_emission(), "join web plan");
    builder.plan_exact_call_argument_merges();
}

/// The same function with the join and the `Return` in separate blocks, so
/// the `Return` has one predecessor and FCS is admitted:
/// `rcx = (rcx == 1) ? 9 : 7; rax = rcx` (join), then `return rax`.
///
/// A named aggregate parameter type makes the SSA plan decline on it (the
/// joined storage is the only candidate and its layout cannot be carried), so
/// the same fixture serves both SSA variants.
fn diamond(carrier: u64) -> PcodeFunction {
    let returned = register(0);
    let cond = varnode(0x900);
    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![register(carrier), constant(1)],
            ),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x3000), cond]),
        ],
    );
    b0.successors = vec![1, 2];
    let mut b1 = block_at(
        0x2000,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(register(carrier)),
                vec![constant(7)],
            ),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x4000)]),
        ],
    );
    b1.successors = vec![3];
    let mut b2 = block_at(
        0x3000,
        2,
        vec![op(
            4,
            PcodeOpcode::Copy,
            Some(register(carrier)),
            vec![constant(9)],
        )],
    );
    b2.successors = vec![3];
    let mut b3 = block_at(
        0x4000,
        3,
        vec![op(
            5,
            PcodeOpcode::Copy,
            Some(returned.clone()),
            vec![register(carrier)],
        )],
    );
    b3.successors = vec![4];
    let b4 = block_at(
        0x4004,
        4,
        vec![op(6, PcodeOpcode::Return, None, vec![returned])],
    );
    pcode_function(vec![b0, b1, b2, b3, b4])
}

/// `rcx = (rcx == 1) ? 9 : 7; rax = rcx; return rax` with the `Return` itself
/// shared by both arms. The join's
/// carrier is the parameter register itself. That is the shape in which a
/// named aggregate parameter type makes the SSA plan decline (the joined
/// storage is the only candidate and its layout cannot be carried), so the
/// same fixture serves both SSA variants.
fn shared_return_join(carrier: u64) -> PcodeFunction {
    let returned = register(0);
    let cond = varnode(0x900);
    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![register(carrier), constant(1)],
            ),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x3000), cond]),
        ],
    );
    b0.successors = vec![1, 2];
    let mut b1 = block_at(
        0x2000,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(register(carrier)),
                vec![constant(7)],
            ),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x4000)]),
        ],
    );
    b1.successors = vec![3];
    let mut b2 = block_at(
        0x3000,
        2,
        vec![op(
            4,
            PcodeOpcode::Copy,
            Some(register(carrier)),
            vec![constant(9)],
        )],
    );
    b2.successors = vec![3];
    let b3 = block_at(
        0x4000,
        3,
        vec![
            op(
                5,
                PcodeOpcode::Copy,
                Some(returned.clone()),
                vec![register(carrier)],
            ),
            op(6, PcodeOpcode::Return, None, vec![returned]),
        ],
    );
    pcode_function(vec![b0, b1, b2, b3])
}

/// A type context that makes the SSA plan decline (the parameter is a named
/// aggregate pointer; see `ssa_conditional_edge_initializes_...`).
fn declining_context() -> PreviewTypeContext {
    let mut context = PreviewTypeContext::default();
    let mut hints = crate::midend::ir::NirFunctionHints::default();
    hints.param_type_names.insert(0, "Node*".into());
    context.function_hints = Some(hints);
    context.struct_types.insert(
        "Node".into(),
        crate::midend::ir::NirStructTypeHint {
            name: "Node".into(),
            size: 16,
            fields: Vec::new(),
            knowledge_id: None,
        },
    );
    context
}

/// The two SSA variants: `true` accepts the plan, `false` declines it.
fn prepared<'a>(
    pcode: &'a PcodeFunction,
    options: &'a MlilPreviewOptions,
    context: Option<&'a PreviewTypeContext>,
    plan_accepted: bool,
) -> PreviewBuilder<'a> {
    let mut builder = PreviewBuilder::new(pcode, options, context);
    run_prelude(&mut builder);
    assert_eq!(
        !builder.ssa_emission.bindings.is_empty(),
        plan_accepted,
        "the fixture must be in the {} SSA variant",
        if plan_accepted {
            "accepted"
        } else {
            "declined"
        }
    );
    builder
}

// ---- the two independent interpreters ------------------------------------

fn low_bytes(size: u32) -> u64 {
    u64::MAX >> (64 - 8 * size)
}

fn signed(value: u64, size: u32) -> i64 {
    let unused = 64 - 8 * size;
    ((value << unused) as i64) >> unused
}

/// What memory holds at `address`: no fixture stores.
fn loaded(address: u64) -> u64 {
    address.wrapping_mul(3)
}

/// What every call returns, in the p-code and in the emitted body.
pub(super) const CALL_RESULT: u64 = 0x1234_5678;

/// The state of a run of the original p-code.
struct PcodeRun {
    registers: BTreeMap<u64, u64>,
    temporaries: BTreeMap<u64, u64>,
}

impl PcodeRun {
    fn read(&self, from: &Varnode) -> u64 {
        let whole = if from.is_constant {
            from.constant_val as u64
        } else if is_register_space_id(from.space_id) {
            self.registers[&from.offset]
        } else {
            self.temporaries[&from.offset]
        };
        whole & low_bytes(from.size)
    }

    fn write(&mut self, to: &Varnode, value: u64) {
        let written = low_bytes(to.size);
        let space = match is_register_space_id(to.space_id) {
            true => &mut self.registers,
            false => &mut self.temporaries,
        };
        let kept = space.get(&to.offset).copied().unwrap_or(0) & !written;
        space.insert(to.offset, kept | (value & written));
    }

    /// The value an operation gives its output.
    fn computed(&self, op: &PcodeOp) -> u64 {
        let input = |index: usize| self.read(&op.inputs[index]);
        let ordered = |index: usize| signed(input(index), op.inputs[index].size);
        match op.opcode {
            PcodeOpcode::IntEqual => u64::from(input(0) == input(1)),
            PcodeOpcode::IntNotEqual => u64::from(input(0) != input(1)),
            PcodeOpcode::IntSLess => u64::from(ordered(0) < ordered(1)),
            PcodeOpcode::IntAnd => input(0) & input(1),
            PcodeOpcode::IntAdd => input(0).wrapping_add(input(1)),
            PcodeOpcode::Copy | PcodeOpcode::IntZExt => input(0),
            PcodeOpcode::Load => loaded(input(1)),
            other => panic!("fixture uses no {other:?}"),
        }
    }

    /// Run a block: the address it jumps to, if it does.
    fn run(&mut self, block: &crate::PcodeBasicBlock) -> Option<u64> {
        for op in &block.ops {
            match op.opcode {
                PcodeOpcode::Return => return None,
                PcodeOpcode::Call => drop(self.registers.insert(0, CALL_RESULT)),
                PcodeOpcode::CBranch if self.read(&op.inputs[1]) == 0 => {}
                PcodeOpcode::CBranch | PcodeOpcode::Branch => {
                    return Some(op.inputs[0].constant_val as u64);
                }
                _ => {
                    let value = self.computed(op);
                    self.write(op.output.as_ref().unwrap(), value);
                }
            }
        }
        None
    }
}

/// What the original p-code returns in `rax` for `rcx = arg`.
fn pcode_result(pcode: &PcodeFunction, carrier: u64, arg: u64) -> u64 {
    let mut run = PcodeRun {
        registers: BTreeMap::from([(carrier, arg)]),
        temporaries: BTreeMap::new(),
    };
    let returns = |op: &PcodeOp| op.opcode == PcodeOpcode::Return;
    let mut at = 0usize;
    loop {
        let block = &pcode.blocks[at];
        let target = run.run(block);
        if target.is_none() && block.ops.iter().any(returns) {
            return run.registers[&0];
        }
        at = match target {
            Some(target) => (pcode.blocks.iter())
                .position(|block| block.start_address == target)
                .expect("a jump goes to a block"),
            None => at + 1,
        };
    }
}

#[derive(Debug, PartialEq)]
enum Flow {
    Done,
    Break,
    Continue,
    Ret(u64),
    Goto(String),
}

fn eval(e: &PreHirExpr, vars: &BTreeMap<String, u64>) -> u64 {
    match e {
        PreHirExpr::Const(c, _) => *c as u64,
        PreHirExpr::Var(v) => *vars
            .get(v)
            .unwrap_or_else(|| panic!("{v} is read before it is assigned")),
        PreHirExpr::Cast {
            ty: NirType::Int { bits, .. },
            expr,
        } => eval(expr, vars) & (u64::MAX >> (64 - bits)),
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => u64::from(eval(expr, vars) == 0),
        PreHirExpr::Call { .. } => CALL_RESULT,
        PreHirExpr::Load {
            ptr,
            ty: NirType::Int { bits, .. },
        } => loaded(eval(ptr, vars)) & low_bytes(bits / 8),
        PreHirExpr::PtrOffset { base, offset } => eval(base, vars).wrapping_add_signed(*offset),
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            binary((*op, ty), eval(lhs, vars), eval(rhs, vars))
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => match eval(cond, vars) {
            0 => eval(else_expr, vars),
            _ => eval(then_expr, vars),
        },
        other => panic!("fixture expression {other:?}"),
    }
}

fn binary((op, ty): (PreHirBinaryOp, &NirType), l: u64, r: u64) -> u64 {
    // The fixtures order 32-bit values only.
    let ordered = || (signed(l, 4), signed(r, 4));
    let holds = match op {
        PreHirBinaryOp::Eq => l == r,
        PreHirBinaryOp::Ne => l != r,
        PreHirBinaryOp::SLt => ordered().0 < ordered().1,
        PreHirBinaryOp::SLe => ordered().0 <= ordered().1,
        PreHirBinaryOp::LogicalOr => l != 0 || r != 0,
        PreHirBinaryOp::LogicalAnd => l != 0 && r != 0,
        _ => return arithmetic((op, ty), l, r),
    };
    u64::from(holds)
}

fn arithmetic((op, ty): (PreHirBinaryOp, &NirType), l: u64, r: u64) -> u64 {
    match (op, ty) {
        (PreHirBinaryOp::Add, NirType::Int { bits, .. }) => l.wrapping_add(r) & low_bytes(bits / 8),
        (PreHirBinaryOp::Or, _) => l | r,
        (PreHirBinaryOp::And, _) => l & r,
        (PreHirBinaryOp::Shl, _) => l << r,
        (PreHirBinaryOp::Shr, _) => l >> r,
        other => panic!("fixture operator {other:?}"),
    }
}

/// One statement's effect: its own flow, before label resolution.
fn step(stmt: &PreHirStmt, vars: &mut BTreeMap<String, u64>, fuel: &mut u32) -> Flow {
    match stmt {
        PreHirStmt::Label(_) => Flow::Done,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            let v = eval(rhs, vars);
            vars.insert(name.clone(), v);
            Flow::Done
        }
        PreHirStmt::Expr(e, _) => {
            eval(e, vars);
            Flow::Done
        }
        PreHirStmt::Block(inner) => exec(inner, vars, fuel),
        PreHirStmt::If { .. } => exec(taken(stmt, vars), vars, fuel),
        // A `break` in a case leaves the `switch` only.
        PreHirStmt::Switch { .. } => match exec(taken(stmt, vars), vars, fuel) {
            Flow::Break => Flow::Done,
            flow => flow,
        },
        PreHirStmt::While { cond, body, .. } => match eval(cond, vars) {
            0 => Flow::Done,
            _ => repeat(cond, body, (vars, fuel)),
        },
        PreHirStmt::DoWhile { cond, body, .. } => repeat(cond, body, (vars, fuel)),
        PreHirStmt::Break => Flow::Break,
        PreHirStmt::Continue => Flow::Continue,
        PreHirStmt::Goto(l) => Flow::Goto(l.clone()),
        PreHirStmt::Return(Some(e), _) => Flow::Ret(eval(e, vars)),
        other => panic!("fixture statement {other:?}"),
    }
}

/// The statements an `if` or a `switch` chooses.
fn taken<'s>(stmt: &'s PreHirStmt, vars: &BTreeMap<String, u64>) -> &'s [PreHirStmt] {
    match stmt {
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => match eval(cond, vars) {
            0 => else_body,
            _ => then_body,
        },
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            // The fixtures switch on 32-bit values only.
            let value = signed(eval(expr, vars), 4);
            let taken = cases.iter().find(|case| case.values.contains(&value));
            taken.map_or(default, |case| &case.body)
        }
        other => panic!("{other:?} chooses nothing"),
    }
}

/// `do body while (cond);`.
fn repeat(
    cond: &PreHirExpr,
    body: &[PreHirStmt],
    (vars, fuel): (&mut BTreeMap<String, u64>, &mut u32),
) -> Flow {
    loop {
        match exec(body, vars, fuel) {
            Flow::Done | Flow::Continue if eval(cond, vars) != 0 => {}
            Flow::Done | Flow::Continue | Flow::Break => return Flow::Done,
            leaves => return leaves,
        }
    }
}

/// Where a `Goto` lands in this list, if the label is here.
fn label_at(list: &[PreHirStmt], label: &str) -> Option<usize> {
    list.iter()
        .position(|s| matches!(s, PreHirStmt::Label(x) if x == label))
}

fn exec(list: &[PreHirStmt], vars: &mut BTreeMap<String, u64>, fuel: &mut u32) -> Flow {
    let mut pc = 0;
    // A loop may have an empty body.
    *fuel = fuel
        .checked_sub(1)
        .expect("emitted body does not terminate");
    while pc < list.len() {
        *fuel = fuel
            .checked_sub(1)
            .expect("emitted body does not terminate");
        match step(&list[pc], vars, fuel) {
            Flow::Done => pc += 1,
            Flow::Goto(l) => match label_at(list, &l) {
                Some(at) => pc = at,
                None => return Flow::Goto(l),
            },
            ret => return ret,
        }
    }
    Flow::Done
}

/// Names read but never assigned: the formals the body expects.
pub(super) fn free_vars(list: &[PreHirStmt], assigned: &mut Vec<String>, read: &mut Vec<String>) {
    fn expr_vars(e: &PreHirExpr, out: &mut Vec<String>) {
        match e {
            PreHirExpr::Var(v) => out.push(v.clone()),
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => expr_vars(expr, out),
            PreHirExpr::Load { ptr, .. } | PreHirExpr::PtrOffset { base: ptr, .. } => {
                expr_vars(ptr, out);
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                expr_vars(lhs, out);
                expr_vars(rhs, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                expr_vars(cond, out);
                expr_vars(then_expr, out);
                expr_vars(else_expr, out);
            }
            _ => {}
        }
    }
    for s in list {
        match s {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n),
                rhs,
                ..
            } => {
                expr_vars(rhs, read);
                assigned.push(n.clone());
            }
            PreHirStmt::Block(b) => free_vars(b, assigned, read),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                expr_vars(cond, read);
                free_vars(body, assigned, read);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                expr_vars(cond, read);
                free_vars(then_body, assigned, read);
                free_vars(else_body, assigned, read);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                expr_vars(expr, read);
                cases
                    .iter()
                    .for_each(|case| free_vars(&case.body, assigned, read));
                free_vars(default, assigned, read);
            }
            PreHirStmt::Return(Some(e), _) => expr_vars(e, read),
            _ => {}
        }
    }
}

/// Runs of `body` against the p-code on `ARGS`; the number of runs checked.
const ARGS: [u64; 11] = [
    0,
    1,
    2,
    3,
    4,
    5,
    7,
    0x8000_0000,
    1 << 32,
    (1 << 32) + 2,
    u64::MAX,
];

pub(super) fn assert_body_matches_pcode(pcode: &PcodeFunction, body: &[PreHirStmt]) -> usize {
    let (mut assigned, mut read) = (Vec::new(), Vec::new());
    free_vars(body, &mut assigned, &mut read);
    read.sort();
    read.dedup();
    // The parameter may be assigned too, once its register is written.
    let is_formal = |v: &&String| !assigned.contains(v) || *v == "param_1";
    let formals: Vec<&String> = read.iter().filter(is_formal).collect();
    assert_eq!(
        formals.len(),
        1,
        "one formal expected, got {formals:?} in {body:#?}"
    );
    for arg in ARGS {
        let mut vars = BTreeMap::from([(formals[0].clone(), arg)]);
        let got = exec(body, &mut vars, &mut 1_000);
        assert_eq!(
            got,
            Flow::Ret(pcode_result(pcode, PARAM_REG, arg)),
            "rcx = {arg:#x}: {body:#?}"
        );
    }
    ARGS.len()
}

// ---- tests ---------------------------------------------------------------

fn body_of(outcome: HostOutcome) -> (Vec<Rc<Region>>, Vec<PreHirStmt>) {
    match outcome {
        HostOutcome::Emitted { cert, body } => (cert, body),
        other => panic!("expected an emitted body, got {other:?}"),
    }
}

fn has_goto(list: &[PreHirStmt]) -> bool {
    list.iter().any(|s| match s {
        PreHirStmt::Goto(_) => true,
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => has_goto(then_body) || has_goto(else_body),
        _ => false,
    })
}

fn seed_config() -> HostConfig {
    HostConfig {
        plan: HostPlan::AllGotos,
        ..HostConfig::default()
    }
}

/// T-14, mechanical part: both SSA variants, two certificates each (the
/// planner's, which falls into the join, and the all-goto seed, which jumps to
/// it). The checker accepts all four (the adapter emits only what it
/// accepts), and each body returns what the p-code returns on every run.
#[test]
fn t14_return_join_under_both_ssa_variants_and_two_certificates() {
    let pcode = diamond(PARAM_REG);
    let options = test_options();
    let context = declining_context();
    let mut runs = 0;
    let mut certificates = Vec::new();
    for plan_accepted in [true, false] {
        let ctx = (!plan_accepted).then_some(&context);
        for (name, config) in [("one pass", HostConfig::default()), ("seed", seed_config())] {
            let mut builder = prepared(&pcode, &options, ctx, plan_accepted);
            let (cert, body) = body_of(structure_by_fcs_detailed(&mut builder, &config).unwrap());
            assert_eq!(name == "seed", has_goto(&body), "{name}: {body:#?}");
            runs += assert_body_matches_pcode(&pcode, &body);
            certificates.push((plan_accepted, cert[0].canon()));
        }
    }
    // Two distinct certificates per variant, not one repeated.
    for variant in [true, false] {
        let mine: Vec<_> = certificates.iter().filter(|(v, _)| *v == variant).collect();
        assert_eq!(mine.len(), 2);
        assert_ne!(mine[0].1, mine[1].1);
    }
    eprintln!("T-14: 4 bodies, {runs} runs checked against the p-code");
}

/// T-11b: the table captured in different block orders, in both SSA variants.
/// The two topological orders (every block after all of its predecessors)
/// must give the same statements. The anti-topological order is the stress:
/// the host resolves a value from what it has already lowered, and on this
/// shape lowering the join's `Return` first reads `rcx` where lowering it
/// after its predecessor reads `rax`. The values are equal here; the point is
/// that the capture order is observable, which is why the adapter captures
/// topologically.
#[test]
fn t11b_capture_order_does_not_change_the_output() {
    let pcode = diamond(PARAM_REG);
    let options = test_options();
    let context = declining_context();
    let mut anti_differs = Vec::new();
    for plan_accepted in [true, false] {
        let ctx = (!plan_accepted).then_some(&context);
        let mut outputs = Vec::new();
        for order in [
            CaptureOrder::Topological,
            CaptureOrder::TopologicalLargestFirst,
            CaptureOrder::AntiTopological,
        ] {
            let mut builder = prepared(&pcode, &options, ctx, plan_accepted);
            let config = HostConfig {
                order,
                ..HostConfig::default()
            };
            let (_, body) = body_of(structure_by_fcs_detailed(&mut builder, &config).unwrap());
            outputs.push(format!("{body:?}"));
        }
        assert_eq!(
            outputs[0], outputs[1],
            "plan_accepted={plan_accepted}: the topological orders disagree"
        );
        anti_differs.push(outputs[0] != outputs[2]);
    }
    // Observable in at least one variant, or the order would not matter at all.
    assert!(
        anti_differs.iter().any(|&d| d),
        "the anti-topological order changed nothing in either variant"
    );
}

fn baseline(builder: &mut PreviewBuilder) -> String {
    format!("{:?}", structure_by_match_fold(builder).expect("baseline"))
}

/// T-12: an FCS attempt leaves the baseline driver's output on the same
/// prepared builder byte-identical to a run with no attempt, whether the
/// attempt emits or is declined by admission (the next test).
#[test]
fn t12_an_fcs_attempt_does_not_change_the_baseline_output() {
    let pcode = diamond(PARAM_REG);
    let options = test_options();
    let want = baseline(&mut prepared(&pcode, &options, None, true));

    let mut emitted = prepared(&pcode, &options, None, true);
    assert!(matches!(
        structure_by_fcs_detailed(&mut emitted, &HostConfig::default()).unwrap(),
        HostOutcome::Emitted { .. }
    ));
    assert_eq!(baseline(&mut emitted), want, "after an emitted attempt");
}

/// T-12, declined by admission, after the terminators have been read: a block
/// that nothing reaches.
#[test]
fn t12_a_declined_attempt_does_not_change_the_baseline_output() {
    let returns = |seq| op(seq, PcodeOpcode::Return, None, vec![register(0)]);
    let b0 = block_at(0x1000, 0, vec![returns(0)]);
    let b1 = block_at(0x2000, 1, vec![returns(1)]);
    let pcode = pcode_function(vec![b0, b1]);
    let options = test_options();
    let want = baseline(&mut prepared_any(&pcode, &options));
    let mut builder = prepared_any(&pcode, &options);
    match structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap() {
        HostOutcome::Declined(HostDecline::Admission(Decline::Unreachable)) => {}
        other => panic!("an unreachable block must be declined, got {other:?}"),
    }
    assert_eq!(baseline(&mut builder), want);
}

/// A prepared builder whatever its SSA variant.
pub(super) fn prepared_any<'a>(
    pcode: &'a PcodeFunction,
    options: &'a MlilPreviewOptions,
) -> PreviewBuilder<'a> {
    let mut builder = PreviewBuilder::new(pcode, options, None);
    run_prelude(&mut builder);
    builder
}

/// The research hook's preview: it returns the body a committing run emits,
/// in both SSA variants, and leaves the baseline's output on the same builder
/// unchanged (it runs on a fork that is thrown away).
#[test]
fn the_research_preview_matches_the_commit_and_leaves_the_host_alone() {
    let pcode = diamond(PARAM_REG);
    let options = test_options();
    let context = declining_context();
    for plan_accepted in [true, false] {
        let ctx = (!plan_accepted).then_some(&context);
        let want = baseline(&mut prepared(&pcode, &options, ctx, plan_accepted));

        let mut previewed = prepared(&pcode, &options, ctx, plan_accepted);
        let preview = preview_by_fcs(&mut previewed, &HostConfig::default())
            .unwrap()
            .expect("the diamond is admitted");
        assert_eq!(
            baseline(&mut previewed),
            want,
            "a preview changed the host (plan_accepted={plan_accepted})"
        );

        let mut committed = prepared(&pcode, &options, ctx, plan_accepted);
        let body = structure_by_fcs(&mut committed, &HostConfig::default())
            .unwrap()
            .expect("the diamond is admitted");
        assert_eq!(
            format!("{preview:?}"),
            format!("{body:?}"),
            "preview and commit disagree (plan_accepted={plan_accepted})"
        );
        assert_body_matches_pcode(&pcode, &body);
    }
}

/// `if (rcx == 1) rcx = 9; rax = rcx; return rax` with the `Return` entered by
/// an arm of the conditional itself: that edge has no block to end in a
/// `return`, so the arm gets one.
fn return_join_entered_by_an_arm(carrier: u64) -> PcodeFunction {
    let (returned, cond) = (register(0), varnode(0x900));
    let copy = |seq, to: Varnode, from: Varnode| op(seq, PcodeOpcode::Copy, Some(to), vec![from]);
    let test = vec![register(carrier), constant(1)];
    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::IntEqual, Some(cond.clone()), test),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x3000), cond]),
        ],
    );
    b0.successors = vec![1, 2];
    let join = block_at(
        0x2000,
        1,
        vec![
            copy(2, returned.clone(), register(carrier)),
            op(3, PcodeOpcode::Return, None, vec![returned]),
        ],
    );
    let mut nine = block_at(
        0x3000,
        2,
        vec![
            copy(4, register(carrier), constant(9)),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    nine.successors = vec![1];
    pcode_function(vec![b0, join, nine])
}

/// A `Return` shared by several ways in, whose value the host recovers per
/// incoming edge: each edge returns its own value, on every run what the p-code
/// returns. (One opaque `Return` for all of them lost a computation on a real
/// function.) Both SSA variants; the preview leaves the host alone.
#[test]
fn each_edge_into_a_shared_return_join_returns_what_the_pcode_does() {
    let options = test_options();
    let context = declining_context();
    for (shape, pcode) in [
        ("jumps", shared_return_join(PARAM_REG)),
        ("an arm", return_join_entered_by_an_arm(PARAM_REG)),
    ] {
        for plan_accepted in [true, false] {
            let ctx = (!plan_accepted).then_some(&context);
            let fresh = || prepared(&pcode, &options, ctx, plan_accepted);
            let want = baseline(&mut fresh());
            let mut previewed = fresh();
            let preview = preview_by_fcs(&mut previewed, &HostConfig::default())
                .unwrap()
                .unwrap_or_else(|| panic!("{shape}, plan_accepted={plan_accepted}: declined"));
            assert_eq!(baseline(&mut previewed), want, "a preview changed the host");
            let (_, body) =
                body_of(structure_by_fcs_detailed(&mut fresh(), &HostConfig::default()).unwrap());
            assert_eq!(format!("{preview:?}"), format!("{body:?}"));
            assert!(!has_goto(&body), "{body:#?}");
            assert_body_matches_pcode(&pcode, &body);
        }
    }
}

/// `entry; if (rcx != 0x80000000) { arm; rax = 7 } return rax`, with `last`
/// run on the way that skips the arm: at the end of the entry block, or in a
/// block of its own.
fn return_after(entry: Vec<PcodeOp>, last: Vec<PcodeOp>, own_block: bool) -> PcodeFunction {
    let cond = varnode(0x900);
    // One of `ARGS`, with bits above the ones a narrow write changes.
    let test = vec![register(PARAM_REG), constant(0x8000_0000)];
    let mut ops = entry;
    let mut kept = Vec::new();
    match own_block {
        true => kept = last,
        false => ops.extend(last),
    }
    ops.push(op(20, PcodeOpcode::IntEqual, Some(cond.clone()), test));
    ops.push(op(
        21,
        PcodeOpcode::CBranch,
        None,
        vec![constant(0x3000), cond],
    ));
    let mut b0 = block_at(0x1000, 0, ops);
    let seven = op(22, PcodeOpcode::Copy, Some(register(0)), vec![constant(7)]);
    let mut b1 = block_at(0x2000, 1, vec![seven]);
    // As lifted: the operand is the return address, not the value.
    let ret = op(24, PcodeOpcode::Return, None, vec![varnode(0x908)]);
    if !own_block {
        b0.successors = vec![1, 2];
        b1.successors = vec![2];
        return pcode_function(vec![b0, b1, block_at(0x3000, 2, vec![ret])]);
    }
    b0.successors = vec![1, 2];
    b1.ops
        .push(op(23, PcodeOpcode::Branch, None, vec![constant(0x4000)]));
    b1.successors = vec![3];
    let mut b2 = block_at(0x3000, 2, kept);
    b2.successors = vec![3];
    pcode_function(vec![b0, b1, b2, block_at(0x4000, 3, vec![ret])])
}

fn write_al(seq: u32, value: i64) -> PcodeOp {
    let al = Varnode {
        size: 1,
        ..register(0)
    };
    op(
        seq,
        PcodeOpcode::Copy,
        Some(al),
        vec![Varnode::constant(value, 1)],
    )
}

fn fcs_body(pcode: &PcodeFunction) -> Vec<PreHirStmt> {
    let options = test_options();
    let mut builder = prepared_any(pcode, &options);
    body_of(structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap()).1
}

/// `rax = rcx; al = 5; if (rcx != 0x80000000) rax = 7; return rax`: the way that
/// keeps `al = 5` returns the bits of `rcx` around it, wherever `rax` was
/// written.
#[test]
fn an_edge_that_last_wrote_part_of_the_return_register_returns_all_of_it() {
    for own_block in [false, true] {
        let whole = op(
            0,
            PcodeOpcode::Copy,
            Some(register(0)),
            vec![register(PARAM_REG)],
        );
        let pcode = return_after(vec![whole], vec![write_al(1, 5)], own_block);
        assert_body_matches_pcode(&pcode, &fcs_body(&pcode));
    }
}

/// 32-bit x86: `if (ebx != 3) return *ebx; last; return eax` as text, with
/// `above` run before the test.
fn x86_32_return_after(above: Vec<PcodeOp>, last: Vec<PcodeOp>) -> String {
    let sized = |of: Varnode, size: u32| Varnode { size, ..of };
    let word = |value: i64| Varnode::constant(value, 4);
    let mut options = test_options();
    options.is_64bit = false;
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.calling_convention = crate::midend::support::CallingConvention::X86_32;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let (eax, ebx) = (sized(register(0), 4), sized(register(0xc), 4));
    let esp = sized(register(0x10), 4);
    let (slot, cond) = (sized(varnode(0x100), 4), sized(varnode(0x900), 1));
    let (byte, target) = (sized(varnode(0x110), 1), sized(varnode(0x120), 4));
    let load = |seq, to: &Varnode, from: &Varnode| {
        let inputs = vec![word(3), from.clone()];
        op(seq, PcodeOpcode::Load, Some(to.clone()), inputs)
    };
    let address = vec![esp.clone(), word(4)];
    let mut entry = vec![
        op(0, PcodeOpcode::IntAdd, Some(slot.clone()), address),
        load(1, &ebx, &slot),
    ];
    entry.extend(above);
    let test = vec![ebx.clone(), word(3)];
    entry.push(op(20, PcodeOpcode::IntEqual, Some(cond.clone()), test));
    let taken = vec![word(0x3000), cond];
    entry.push(op(21, PcodeOpcode::CBranch, None, taken));
    let mut b0 = block_at(0x1000, 0, entry);
    b0.successors = vec![1, 2];
    let widened = op(23, PcodeOpcode::IntZExt, Some(eax), vec![byte.clone()]);
    let jump = op(24, PcodeOpcode::Branch, None, vec![word(0x4000)]);
    let mut b1 = block_at(0x2000, 1, vec![load(22, &byte, &ebx), widened, jump]);
    b1.successors = vec![3];
    let mut b2 = block_at(0x3000, 2, last);
    b2.successors = vec![3];
    // As lifted: the operand is the return address, not the value.
    let ret = op(26, PcodeOpcode::Return, None, vec![target.clone()]);
    let b3 = block_at(0x4000, 3, vec![load(25, &target, &esp), ret]);
    let pcode = pcode_function(vec![b0, b1, b2, b3]);
    crate::midend::render_mlil_preview(&pcode, "f", 0x1000, &options).expect("render the function")
}

/// `f(); al = 9`, with the call right before the write or above the test: the
/// bits around the 9 are what `f` left, so the 9 is returned and not the call's
/// result.
#[test]
fn bits_a_call_left_around_the_last_write_are_not_returned() {
    let call = || {
        op(
            4,
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x9000, 4)],
        )
    };
    for code in [
        x86_32_return_after(Vec::new(), vec![call(), write_al(5, 9)]),
        x86_32_return_after(vec![call()], vec![write_al(5, 9)]),
    ] {
        assert!(
            code.contains("return 9;") && !code.contains("return sub_9000"),
            "{code}"
        );
    }
}

/// `size` bytes of the register at `offset`.
fn sized_register(offset: u64, size: u32) -> Varnode {
    Varnode {
        size,
        ..register(offset)
    }
}

/// `eax = zext(*ebx); al = al + 3`, also with copies between the load and
/// `eax`: the bits above `al` are zero, so the sum of the bytes is the whole
/// value and nothing is put around it.
#[test]
fn zero_bits_above_the_last_write_are_not_spelled_out() {
    let byte = Varnode {
        size: 1,
        ..varnode(0x130)
    };
    let wide = Varnode {
        size: 4,
        ..varnode(0x140)
    };
    let (eax, ecx) = (sized_register(0, 4), sized_register(8, 4));
    let from = vec![Varnode::constant(3, 4), sized_register(0xc, 4)];
    let sum = vec![sized_register(0, 1), Varnode::constant(3, 1)];
    let widen = |to: &Varnode| {
        op(
            6,
            PcodeOpcode::IntZExt,
            Some(to.clone()),
            vec![byte.clone()],
        )
    };
    let copy = |seq, to: &Varnode, of: &Varnode| {
        op(seq, PcodeOpcode::Copy, Some(to.clone()), vec![of.clone()])
    };
    for set in [
        vec![widen(&eax)],
        vec![widen(&wide), copy(7, &ecx, &wide), copy(8, &eax, &ecx)],
    ] {
        let mut last = vec![op(5, PcodeOpcode::Load, Some(byte.clone()), from.clone())];
        last.extend(set);
        let al = Some(sized_register(0, 1));
        last.push(op(9, PcodeOpcode::IntAdd, al, sum.clone()));
        let code = x86_32_return_after(Vec::new(), last);
        assert!(code.contains("+ 3") && !code.contains("<<"), "{code}");
    }
}

/// `to = value`, then the zero extension x86-64 gives every 32-bit write.
fn write_word(seq: u32, opcode: PcodeOpcode, to: u64, from: Vec<Varnode>) -> [PcodeOp; 2] {
    let low = sized_register(to, 4);
    [
        op(seq, opcode, Some(low.clone()), from),
        op(seq + 1, PcodeOpcode::IntZExt, Some(register(to)), vec![low]),
    ]
}

/// `if (condition) goto target`, as two operations.
fn skip_to(seq: u32, target: Varnode, test: [Varnode; 2]) -> [PcodeOp; 2] {
    let taken = Varnode {
        size: 1,
        ..varnode(0x900 + u64::from(seq) * 8)
    };
    [
        op(seq, PcodeOpcode::IntEqual, Some(taken.clone()), test.into()),
        op(seq + 1, PcodeOpcode::CBranch, None, vec![target, taken]),
    ]
}

/// x86-64: `entry; if (ecx != 0) { arm }; return`, where a second block of
/// the arm, if there is one, is the way `arm` falls through.
fn x86_64_return_after(
    mut entry: Vec<PcodeOp>,
    arm: Vec<PcodeOp>,
    second: Vec<PcodeOp>,
) -> PcodeFunction {
    let word = |value: i64| Varnode::constant(value, 4);
    entry.extend(skip_to(
        2,
        constant(0x4000),
        [sized_register(PARAM_REG, 4), word(0)],
    ));
    let (target, rsp) = (varnode(0x120), register(0x20));
    let pop = vec![word(3), rsp.clone()];
    let ret = vec![
        op(60, PcodeOpcode::Load, Some(target.clone()), pop),
        op(
            61,
            PcodeOpcode::IntAdd,
            Some(rsp.clone()),
            vec![rsp, constant(8)],
        ),
        op(62, PcodeOpcode::Return, None, vec![target]),
    ];
    let mut blocks = vec![block_at(0x1000, 0, entry), block_at(0x2000, 1, arm)];
    if !second.is_empty() {
        blocks.push(block_at(0x3000, 2, second));
    }
    let last = blocks.len() as u32;
    for (at, block) in (0..).zip(&mut blocks) {
        block.successors = match at + 1 == last {
            true => vec![last],
            false => vec![at + 1, last],
        };
    }
    blocks.push(block_at(0x4000, last, ret));
    pcode_function(blocks)
}

/// `eax = edx`, or `eax = r8d; cmove eax, edx; al = [r9]`: whether the bits
/// around the byte are those of `edx` is decided inside the block, so the edge
/// returns the byte and does not claim that they are zero.
#[test]
fn bits_a_skipped_write_may_have_set_are_not_returned() {
    let word = |value: i64| Varnode::constant(value, 4);
    let kept = Varnode {
        size: 4,
        ..varnode(0x140)
    };
    let byte = Varnode {
        size: 1,
        ..varnode(0x130)
    };
    let (eax, al) = (sized_register(0, 4), sized_register(0, 1));
    let mut arm = write_word(10, PcodeOpcode::Copy, 0, vec![sized_register(0x80, 4)]).to_vec();
    let edx = sized_register(0x10, 4);
    let entry = write_word(0, PcodeOpcode::Copy, 0, vec![edx.clone()]).to_vec();
    arm.push(op(12, PcodeOpcode::Copy, Some(kept.clone()), vec![edx]));
    let whole = Some(register(0));
    arm.push(op(13, PcodeOpcode::IntZExt, whole, vec![eax.clone()]));
    // Two operations on from the branch: past the next write.
    let test = [sized_register(PARAM_REG, 4), word(5)];
    arm.extend(skip_to(14, word(2), test));
    arm.push(op(16, PcodeOpcode::Copy, Some(eax), vec![kept]));
    let from = vec![word(3), register(0x88)];
    arm.push(op(17, PcodeOpcode::Load, Some(byte.clone()), from));
    arm.push(op(18, PcodeOpcode::Copy, Some(al), vec![byte]));
    let pcode = x86_64_return_after(entry, arm, Vec::new());
    let code = crate::midend::render_mlil_preview(&pcode, "f", 0x1000, &test_options())
        .expect("render the function");
    assert!(!code.contains("return (uint)*"), "{code}");
}

/// `eax = zext(dl) << cl; al = al | [r9]; [r9] = al`: the variable that held
/// the shift holds the byte by the time of the return, so the bits above `al`
/// are not read from it. The way that goes on uses `al` and changes `r8`, whose
/// value `rax` had at first; the bits above `al` then have no variable of their
/// own.
#[test]
fn a_last_write_that_replaced_the_older_value_is_not_read_as_it() {
    let word = |value: i64| Varnode::constant(value, 4);
    let byte = Varnode {
        size: 1,
        ..varnode(0x130)
    };
    let (eax, al) = (sized_register(0, 4), sized_register(0, 1));
    let (dl, cl, r9) = (
        sized_register(0x10, 1),
        sized_register(PARAM_REG, 1),
        register(0x88),
    );
    let mut arm = write_word(10, PcodeOpcode::IntZExt, 0, vec![dl]).to_vec();
    arm.extend(write_word(12, PcodeOpcode::IntLeft, 0, vec![eax, cl]));
    let from = vec![word(3), r9.clone()];
    arm.push(op(14, PcodeOpcode::Load, Some(byte.clone()), from));
    let either = vec![al.clone(), byte];
    arm.push(op(15, PcodeOpcode::IntOr, Some(al.clone()), either));
    arm.push(op(
        16,
        PcodeOpcode::Store,
        None,
        vec![word(3), r9, al.clone()],
    ));
    let test = [sized_register(0x88, 4), word(5)];
    arm.extend(skip_to(17, constant(0x4000), test));
    let to = vec![word(3), register(0x88), al];
    let mut second = vec![op(30, PcodeOpcode::Store, None, to)];
    let shifted = vec![sized_register(0x80, 4), word(13)];
    second.extend(write_word(31, PcodeOpcode::IntRight, 0x80, shifted));
    second.extend(write_word(33, PcodeOpcode::Copy, 0, vec![word(7)]));
    let entry = op(
        0,
        PcodeOpcode::Copy,
        Some(register(0)),
        vec![register(0x80)],
    );
    let body = format!(
        "{:?}",
        fcs_body(&x86_64_return_after(vec![entry], arm, second))
    );
    // The mask that takes the bits above `al` must read the shift's own
    // variable (`uVar3`), never the variable overwritten by the byte `or` (`rax`).
    let mask_target = body
        .split_once("rhs: Const(-256")
        .and_then(|(before, _)| before.rsplit_once("Var(\""))
        .map(|(_, rest)| rest.split('"').next().unwrap_or_default());
    if let Some(var) = mask_target {
        let byte_or_target = format!("lhs: Var(\"{var}\"), rhs: Binary {{ op: Or");
        assert!(
            !body.contains(&byte_or_target),
            "upper bits above `al` were read from the variable overwritten by the byte `or` ({var}):\n{body}"
        );
    }
}

/// `if (rcx == 1) return 9; goto 0x9000` where `0x9000` is outside the
/// function: a tail jump.
fn tail_jump_or_return() -> PcodeFunction {
    let returned = register(0);
    let cond = varnode(0x900);
    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![register(PARAM_REG), constant(1)],
            ),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x3000), cond]),
        ],
    );
    b0.successors = vec![1, 2];
    let b1 = block_at(
        0x2000,
        1,
        vec![op(2, PcodeOpcode::Branch, None, vec![constant(0x9000)])],
    );
    let b2 = block_at(
        0x3000,
        2,
        vec![
            op(
                3,
                PcodeOpcode::Copy,
                Some(returned.clone()),
                vec![constant(9)],
            ),
            op(4, PcodeOpcode::Return, None, vec![returned]),
        ],
    );
    pcode_function(vec![b0, b1, b2])
}

/// The real host's statement for a tail jump is placed as a leaf, exactly as
/// the host makes it, and the preview leaves the host alone.
#[test]
fn a_tail_jump_is_placed_as_the_host_states_it() {
    let pcode = tail_jump_or_return();
    let options = test_options();
    let want = baseline(&mut prepared_any(&pcode, &options));

    let mut host = prepared_any(&pcode, &options);
    let LoweredTerminator::Unsupported {
        evidence,
        target_expr,
    } = host.lower_block_terminator(1).unwrap()
    else {
        panic!("the fixture must end block 1 in a transfer out of the function");
    };
    let jump = format!(
        "{:?}",
        host.emit_unsupported_control_surface(evidence, target_expr)
    );

    let mut previewed = prepared_any(&pcode, &options);
    let preview = preview_by_fcs(&mut previewed, &HostConfig::default())
        .unwrap()
        .expect("a tail jump is admitted");
    assert_eq!(baseline(&mut previewed), want, "a preview changed the host");

    let mut committed = prepared_any(&pcode, &options);
    let (_, body) =
        body_of(structure_by_fcs_detailed(&mut committed, &HostConfig::default()).unwrap());
    assert!(!has_goto(&body));
    let text = format!("{body:?}");
    assert_eq!(format!("{preview:?}"), text);
    assert_eq!(
        text.matches(&jump).count(),
        1,
        "{jump}\nnot once in\n{text}"
    );
}

/// `do { f(); if (rdx) g++; } while (--n);` -- the loop tests the second
/// argument register after a call may have written it, so the builder leaves
/// the test reading the register itself.
fn loop_testing_a_register_a_call_clobbered() -> PcodeFunction {
    let (second, count, hits) = (register(0x10), register(0xa0), register(0xa8));
    let (skip, again) = (varnode(0x900), varnode(0x910));
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::Copy,
            Some(count.clone()),
            vec![constant(8)],
        )],
    );
    entry.successors = vec![1];
    let mut test = block_at(
        0x2000,
        1,
        vec![
            op(1, PcodeOpcode::Call, None, vec![constant(0x9000)]),
            op(
                2,
                PcodeOpcode::IntEqual,
                Some(skip.clone()),
                vec![second, constant(0)],
            ),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x4000), skip]),
        ],
    );
    test.successors = vec![2, 3];
    let mut hit = block_at(
        0x3000,
        2,
        vec![op(
            4,
            PcodeOpcode::IntAdd,
            Some(hits.clone()),
            vec![hits.clone(), constant(1)],
        )],
    );
    hit.successors = vec![3];
    let mut step = block_at(
        0x4000,
        3,
        vec![
            op(
                5,
                PcodeOpcode::IntSub,
                Some(count.clone()),
                vec![count.clone(), constant(1)],
            ),
            op(
                6,
                PcodeOpcode::IntNotEqual,
                Some(again.clone()),
                vec![count, constant(0)],
            ),
            op(7, PcodeOpcode::CBranch, None, vec![constant(0x2000), again]),
        ],
    );
    step.successors = vec![1, 4];
    let exit = block_at(
        0x5000,
        4,
        vec![op(8, PcodeOpcode::Return, None, vec![hits])],
    );
    pcode_function(vec![entry, test, hit, step, exit])
}

/// The whole pipeline on a loop FCS nests. The builder leaves the test reading
/// `rdx` itself, and entry-parameter promotion is what names that read; it must
/// see into the loop as it does on an unstructured body.
#[test]
fn a_register_tested_only_in_a_loop_fcs_nests_is_promoted() {
    let name = concat!(
        module_path!(),
        "::a_register_tested_only_in_a_loop_fcs_nests_is_promoted"
    );
    if !in_forced_fcs_run(name) {
        return;
    }
    let pcode = loop_testing_a_register_a_call_clobbered();
    let text =
        crate::midend::orchestrate::render_mlil_preview(&pcode, "f", 0x1000, &test_options())
            .expect("render");
    assert!(
        text.contains("while (") && !text.contains("goto"),
        "FCS did not nest the loop:\n{text}"
    );
    let signature = text.lines().find(|line| line.contains(" f(")).expect("f");
    // The one parameter is the register: without it the test reads a variable
    // nothing gives a value.
    assert!(signature.ends_with("f(long long a1)"), "{text}");
    assert!(text.contains("if (a1)"), "{text}");
}
