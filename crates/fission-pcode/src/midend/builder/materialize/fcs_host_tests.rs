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

use super::*;
use crate::midend::builder::materialize::test_support::{
    block_at, constant, op, pcode_function, test_options, varnode,
};
use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
use fission_midend_structuring::collapse_driver::structure_by_match_fold;
use fission_midend_structuring::fcs::chart::{Config, Family, Mode};
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, preview_by_fcs, structure_by_fcs,
    structure_by_fcs_detailed,
};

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

/// What the original p-code returns in `rax` for `rcx = arg`.
fn pcode_result(pcode: &PcodeFunction, carrier: u64, arg: u64) -> u64 {
    let mut regs: BTreeMap<u64, u64> = BTreeMap::from([(carrier, arg)]);
    let mut uniq: BTreeMap<u64, u64> = BTreeMap::new();
    let value = |v: &Varnode, regs: &BTreeMap<u64, u64>, uniq: &BTreeMap<u64, u64>| {
        let whole = if v.is_constant {
            v.constant_val as u64
        } else if v.space_id == RUST_SLEIGH_REGISTER_SPACE_ID {
            regs[&v.offset]
        } else {
            uniq[&v.offset]
        };
        whole & low_bytes(v.size)
    };
    let write = |to: &Varnode, r: u64, regs: &mut BTreeMap<u64, u64>| {
        let written = low_bytes(to.size);
        let kept = regs.get(&to.offset).copied().unwrap_or(0) & !written;
        regs.insert(to.offset, kept | (r & written));
    };
    let mut at = 0usize;
    loop {
        let blk = &pcode.blocks[at];
        let mut next = blk.successors.first().map(|s| *s as usize);
        for o in &blk.ops {
            match o.opcode {
                PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual | PcodeOpcode::IntSLess => {
                    let [l, r] = [0, 1].map(|input| value(&o.inputs[input], &regs, &uniq));
                    let r = u64::from(match o.opcode {
                        PcodeOpcode::IntEqual => l == r,
                        PcodeOpcode::IntNotEqual => l != r,
                        _ => signed(l, o.inputs[0].size) < signed(r, o.inputs[0].size),
                    });
                    let to = o.output.as_ref().unwrap();
                    match is_register_space_id(to.space_id) {
                        true => write(to, r, &mut regs),
                        false => drop(uniq.insert(to.offset, r)),
                    }
                }
                PcodeOpcode::IntAnd => {
                    let [l, r] = [0, 1].map(|input| value(&o.inputs[input], &regs, &uniq));
                    uniq.insert(o.output.as_ref().unwrap().offset, l & r);
                }
                PcodeOpcode::IntAdd => {
                    let r = value(&o.inputs[0], &regs, &uniq).wrapping_add(value(
                        &o.inputs[1],
                        &regs,
                        &uniq,
                    ));
                    write(o.output.as_ref().unwrap(), r, &mut regs);
                }
                PcodeOpcode::Copy | PcodeOpcode::IntZExt => {
                    let r = value(&o.inputs[0], &regs, &uniq);
                    write(o.output.as_ref().unwrap(), r, &mut regs);
                }
                PcodeOpcode::Load => {
                    let to = o.output.as_ref().unwrap();
                    let r = loaded(value(&o.inputs[1], &regs, &uniq)) & low_bytes(to.size);
                    match is_register_space_id(to.space_id) {
                        true => write(to, r, &mut regs),
                        false => drop(uniq.insert(to.offset, r)),
                    }
                }
                PcodeOpcode::Call => {
                    regs.insert(0, CALL_RESULT);
                }
                PcodeOpcode::CBranch => {
                    let taken = value(&o.inputs[1], &regs, &uniq) != 0;
                    let target = o.inputs[0].constant_val as u64;
                    let to = pcode.blocks.iter().position(|b| b.start_address == target);
                    next = if taken { to } else { Some(at + 1) };
                }
                PcodeOpcode::Branch => {
                    let target = o.inputs[0].constant_val as u64;
                    next = pcode.blocks.iter().position(|b| b.start_address == target);
                }
                PcodeOpcode::Return => return regs[&0],
                other => panic!("fixture uses no {other:?}"),
            }
        }
        at = next.expect("a block that does not return has a successor");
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
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } => u64::from(eval(lhs, vars) == eval(rhs, vars)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } => u64::from(eval(lhs, vars) != eval(rhs, vars)),
        PreHirExpr::Binary {
            op: op @ (PreHirBinaryOp::SLt | PreHirBinaryOp::SLe),
            lhs,
            rhs,
            ..
        } => {
            // The fixtures order 32-bit values only.
            let [l, r] = [lhs, rhs].map(|side| signed(eval(side, vars) & 0xffff_ffff, 4));
            u64::from(l < r || (l == r && *op == PreHirBinaryOp::SLe))
        }
        PreHirExpr::Call { .. } => CALL_RESULT,
        PreHirExpr::Load {
            ptr,
            ty: NirType::Int { bits, .. },
        } => loaded(eval(ptr, vars)) & low_bytes(bits / 8),
        PreHirExpr::PtrOffset { base, offset } => eval(base, vars).wrapping_add_signed(*offset),
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let (l, r) = (eval(lhs, vars), eval(rhs, vars));
            match op {
                PreHirBinaryOp::Add => {
                    let bits = match ty {
                        NirType::Int { bits, .. } => *bits,
                        other => panic!("fixture sum of type {other:?}"),
                    };
                    l.wrapping_add(r) & low_bytes(bits / 8)
                }
                PreHirBinaryOp::LogicalOr => u64::from(l != 0 || r != 0),
                PreHirBinaryOp::LogicalAnd => u64::from(l != 0 && r != 0),
                PreHirBinaryOp::Or => l | r,
                PreHirBinaryOp::And => l & r,
                PreHirBinaryOp::Shl => l << r,
                PreHirBinaryOp::Shr => l >> r,
                other => panic!("fixture operator {other:?}"),
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            if eval(cond, vars) != 0 {
                eval(then_expr, vars)
            } else {
                eval(else_expr, vars)
            }
        }
        other => panic!("fixture expression {other:?}"),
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
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            let body = if eval(cond, vars) != 0 {
                then_body
            } else {
                else_body
            };
            exec(body, vars, fuel)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            // The fixtures switch on 32-bit values only.
            let value = signed(eval(expr, vars) & 0xffff_ffff, 4);
            let taken = cases.iter().find(|case| case.values.contains(&value));
            exec(taken.map_or(default, |case| &case.body), vars, fuel)
        }
        PreHirStmt::While { cond, body, .. } => {
            while eval(cond, vars) != 0 {
                match exec(body, vars, fuel) {
                    Flow::Done | Flow::Continue => {}
                    Flow::Break => break,
                    leaves => return leaves,
                }
            }
            Flow::Done
        }
        PreHirStmt::DoWhile { cond, body, .. } => loop {
            match exec(body, vars, fuel) {
                Flow::Done | Flow::Continue if eval(cond, vars) != 0 => {}
                Flow::Done | Flow::Continue | Flow::Break => return Flow::Done,
                leaves => return leaves,
            }
        },
        PreHirStmt::Break => Flow::Break,
        PreHirStmt::Continue => Flow::Continue,
        PreHirStmt::Goto(l) => Flow::Goto(l.clone()),
        PreHirStmt::Return(Some(e), _) => Flow::Ret(eval(e, vars)),
        other => panic!("fixture statement {other:?}"),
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
fn free_vars(list: &[PreHirStmt], assigned: &mut Vec<String>, read: &mut Vec<String>) {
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

fn body_of(outcome: HostOutcome) -> (fission_midend_structuring::fcs::Plan, Vec<PreHirStmt>) {
    match outcome {
        HostOutcome::Emitted { plan, body } => (plan, body),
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
        fcs: Config {
            mode: Mode::Restricted(Family::Intervals(Vec::new())),
            ..Config::default()
        },
        ..HostConfig::default()
    }
}

/// T-14, mechanical part: both SSA variants, two certificates each (the
/// optimum, which falls into the join, and the all-goto seed, which jumps to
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
        for (name, config) in [("optimum", HostConfig::default()), ("seed", seed_config())] {
            let mut builder = prepared(&pcode, &options, ctx, plan_accepted);
            let (plan, body) = body_of(structure_by_fcs_detailed(&mut builder, &config).unwrap());
            assert_eq!(name == "seed", plan.chose_seed, "{name}");
            assert_eq!(name == "seed", has_goto(&body), "{name}: {body:#?}");
            runs += assert_body_matches_pcode(&pcode, &body);
            certificates.push((plan_accepted, plan.cert.canon()));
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
/// attempt emits, is declined by admission, or exhausts its own budget.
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

    let mut exhausted = prepared(&pcode, &options, None, true);
    let cfg = HostConfig {
        fcs: Config {
            exact_budget: Some(1),
            ..Config::default()
        },
        ..HostConfig::default()
    };
    assert!(matches!(
        structure_by_fcs_detailed(&mut exhausted, &cfg).unwrap(),
        HostOutcome::Inconclusive { .. }
    ));
    assert_eq!(baseline(&mut exhausted), want, "after an exhausted attempt");
}

/// T-12, declined by admission: a loop.
#[test]
fn t12_a_declined_attempt_does_not_change_the_baseline_output() {
    let carrier = register(PARAM_REG);
    let cond = varnode(0x900);
    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![carrier, constant(1)],
            ),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x1000), cond]),
        ],
    );
    b0.successors = vec![1, 0];
    let b1 = block_at(
        0x2000,
        1,
        vec![op(2, PcodeOpcode::Return, None, vec![register(0)])],
    );
    let pcode = pcode_function(vec![b0, b1]);
    let options = test_options();
    let want = baseline(&mut prepared_any(&pcode, &options));
    let mut builder = prepared_any(&pcode, &options);
    match structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap() {
        HostOutcome::Declined(HostDecline::Admission(_)) => {}
        other => panic!("a loop must be declined, got {other:?}"),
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
/// `return`, so it leaves by a guard.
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

/// `rax = rcx; al = 5; if (rcx != 0x80000000) rax = 7; return rax`: the arm that keeps
/// `al = 5` returns the bits of `rcx` around it.
#[test]
fn an_edge_that_last_wrote_part_of_the_return_register_returns_all_of_it() {
    let (rax, cond) = (register(0), varnode(0x900));
    let al = Varnode {
        size: 1,
        ..rax.clone()
    };
    let copy = |seq, to: Varnode, from: Varnode| op(seq, PcodeOpcode::Copy, Some(to), vec![from]);
    // One of `ARGS`, with bits above the ones `al` writes.
    let test = vec![register(PARAM_REG), constant(0x8000_0000)];
    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            copy(0, rax.clone(), register(PARAM_REG)),
            copy(1, al, Varnode::constant(5, 1)),
            op(2, PcodeOpcode::IntEqual, Some(cond.clone()), test),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x3000), cond]),
        ],
    );
    b0.successors = vec![1, 2];
    let mut b1 = block_at(0x2000, 1, vec![copy(4, rax, constant(7))]);
    b1.successors = vec![2];
    // As lifted: the operand is the return address, not the value.
    let ret = op(5, PcodeOpcode::Return, None, vec![varnode(0x908)]);
    let b2 = block_at(0x3000, 2, vec![ret]);
    let pcode = pcode_function(vec![b0, b1, b2]);
    let options = test_options();
    let mut builder = prepared_any(&pcode, &options);
    let (_, body) =
        body_of(structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap());
    assert_body_matches_pcode(&pcode, &body);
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
    let (plan, body) =
        body_of(structure_by_fcs_detailed(&mut committed, &HostConfig::default()).unwrap());
    assert_eq!(plan.cost.g, 0);
    let text = format!("{body:?}");
    assert_eq!(format!("{preview:?}"), text);
    assert_eq!(
        text.matches(&jump).count(),
        1,
        "{jump}\nnot once in\n{text}"
    );
}
