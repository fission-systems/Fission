//! End-to-end tests for the direct `&FlatPreHirFunction` FCS adapter
//! (ADR 0046, NB-02). Exercises `validate -> View -> Plan -> Emit -> Check ->
//! PreHirFunction` with zero `StructuringHost` dependency and compares runtime
//! trace and return values against direct block execution on `FlatPreHir`.

use std::collections::BTreeMap;
use std::rc::Rc;

use fission_core::CallingConvention;
use fission_midend_core::ir::{BindingId, IrInvariantSet, NirBindingOrigin, NirType, StmtOrigin};
use fission_midend_prehir::{
    BlockId, FlatAbiContract, FlatBinding, FlatBlock, FlatPreHirFunction, FlatSideMetadata,
    FlatStorage, FlatStorageEntry, FlatSwitchCase, FlatTerm, PreHirBinaryOp, PreHirExpr,
    PreHirFunction, PreHirLValue, PreHirStmt, StorageId, validate_prehir_function,
};
use fission_midend_structuring::block_label;
use fission_midend_structuring::fcs::host::HostPlan;
use fission_midend_structuring::fcs::{
    FlatFcsConfig, FlatFcsDecline, FlatFcsOutcome, structure_flat_prehir_by_fcs,
    structure_flat_prehir_by_fcs_detailed,
};

const STEP_LIMIT: usize = 512;

fn i32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn u32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: false,
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn c_i32(v: i64) -> PreHirExpr {
    PreHirExpr::Const(v, i32_ty())
}

fn c_u32(v: i64) -> PreHirExpr {
    PreHirExpr::Const(v, u32_ty())
}

fn cmp(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

fn add(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: i32_ty(),
    }
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
        origin: StmtOrigin::NONE,
    }
}

fn call_stmt(target: &str, args: Vec<PreHirExpr>) -> PreHirStmt {
    PreHirStmt::Expr(
        PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty: NirType::Unknown,
        },
        StmtOrigin::NONE,
    )
}

fn call_expr(target: &str, args: Vec<PreHirExpr>) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty: i32_ty(),
    }
}

fn storage(id: u32, size: u32) -> FlatStorageEntry {
    FlatStorageEntry {
        id: StorageId(id),
        storage: FlatStorage::Temp { size },
    }
}

fn binding(id: u32, name: &str, ty: NirType, storage_id: u32) -> FlatBinding {
    FlatBinding {
        id: BindingId(id),
        name: name.to_string(),
        ty,
        surface_type_name: None,
        storage: StorageId(storage_id),
        origin: None,
        initializer: None,
        register_origin: None,
        instruction_addresses: Vec::new(),
    }
}

fn blk(id: u32, stmts: Vec<PreHirStmt>, term: FlatTerm) -> FlatBlock {
    FlatBlock {
        id: BlockId(id),
        target_key: 0x1000 + u64::from(id) * 0x10,
        start_address: 0x1000 + u64::from(id) * 0x10,
        stmts,
        term,
        only_computes: false,
        is_synthetic_edge_block: false,
    }
}

fn make_flat(
    name: &str,
    blocks: Vec<FlatBlock>,
    bindings: Vec<FlatBinding>,
    param_ids: Vec<BindingId>,
) -> FlatPreHirFunction {
    let storages = bindings.iter().map(|b| storage(b.storage.0, 4)).collect();
    FlatPreHirFunction {
        name: name.to_string(),
        entry: BlockId(0),
        landing_pads: Vec::new(),
        blocks,
        storages,
        bindings,
        param_ids,
        return_type: i32_ty(),
        surface_return_type_name: None,
        abi: FlatAbiContract::default(),
        metadata: FlatSideMetadata::default(),
        stats: Default::default(),
    }
}

// ---- Independent evaluators for FlatPreHir and structured PreHir --------

#[derive(Default)]
struct Machine {
    vars: BTreeMap<String, i64>,
    trace: Vec<String>,
    steps: usize,
}

impl Machine {
    fn new(inputs: &[(&str, i64)]) -> Self {
        let mut vars = BTreeMap::new();
        for &(name, value) in inputs {
            vars.insert(name.to_string(), value);
        }
        Self {
            vars,
            trace: Vec::new(),
            steps: 0,
        }
    }

    fn tick(&mut self) {
        self.steps += 1;
        assert!(self.steps <= STEP_LIMIT, "evaluator exceeded step limit");
    }

    fn eval_expr(&mut self, expr: &PreHirExpr) -> i64 {
        match expr {
            PreHirExpr::Var(name) => *self.vars.get(name).unwrap_or(&0),
            PreHirExpr::Const(value, _) => *value,
            PreHirExpr::Unary { op, expr, .. } => {
                let v = self.eval_expr(expr);
                match op {
                    fission_midend_prehir::PreHirUnaryOp::Neg => v.wrapping_neg(),
                    fission_midend_prehir::PreHirUnaryOp::Not => i64::from(v == 0),
                    fission_midend_prehir::PreHirUnaryOp::BitNot => !v,
                }
            }
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                match op {
                    PreHirBinaryOp::LogicalAnd => {
                        return i64::from(self.eval_expr(lhs) != 0 && self.eval_expr(rhs) != 0);
                    }
                    PreHirBinaryOp::LogicalOr => {
                        return i64::from(self.eval_expr(lhs) != 0 || self.eval_expr(rhs) != 0);
                    }
                    _ => {}
                }
                let a = self.eval_expr(lhs);
                let b = self.eval_expr(rhs);
                match op {
                    PreHirBinaryOp::Add => a.wrapping_add(b),
                    PreHirBinaryOp::Sub => a.wrapping_sub(b),
                    PreHirBinaryOp::Eq => i64::from(a == b),
                    PreHirBinaryOp::Ne => i64::from(a != b),
                    PreHirBinaryOp::Lt => i64::from((a as u32) < (b as u32)),
                    PreHirBinaryOp::Le => i64::from((a as u32) <= (b as u32)),
                    PreHirBinaryOp::Gt => i64::from((a as u32) > (b as u32)),
                    PreHirBinaryOp::Ge => i64::from((a as u32) >= (b as u32)),
                    PreHirBinaryOp::SLt => i64::from((a as i32) < (b as i32)),
                    PreHirBinaryOp::SLe => i64::from((a as i32) <= (b as i32)),
                    PreHirBinaryOp::SGt => i64::from((a as i32) > (b as i32)),
                    PreHirBinaryOp::SGe => i64::from((a as i32) >= (b as i32)),
                    other => panic!("unsupported op in test evaluator: {other:?}"),
                }
            }
            PreHirExpr::Call { target, args, .. } => {
                let vals: Vec<String> = args
                    .iter()
                    .map(|arg| self.eval_expr(arg).to_string())
                    .collect();
                self.trace.push(format!("{target}({})", vals.join(",")));
                vals.len() as i64 + 10
            }
            other => panic!("unsupported expr in test evaluator: {other:?}"),
        }
    }

    fn exec_simple_stmt(&mut self, stmt: &PreHirStmt) -> Option<Option<i64>> {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let value = self.eval_expr(rhs);
                self.vars.insert(name.clone(), value);
                None
            }
            PreHirStmt::Expr(expr, _) => {
                let _ = self.eval_expr(expr);
                None
            }
            PreHirStmt::Return(value, _) => Some(value.as_ref().map(|expr| self.eval_expr(expr))),
            PreHirStmt::Block(body) => {
                for inner in body.iter() {
                    if let Some(ret) = self.exec_simple_stmt(inner) {
                        return Some(ret);
                    }
                }
                None
            }
            other => panic!("unexpected statement in flat block: {other:?}"),
        }
    }
}

fn eval_flat(func: &FlatPreHirFunction, inputs: &[(&str, i64)]) -> (Option<i64>, Vec<String>) {
    let mut m = Machine::new(inputs);
    let mut cur = func.entry;
    loop {
        m.tick();
        let block = func.block(cur).expect("valid block");
        for stmt in &block.stmts {
            if let Some(ret) = m.exec_simple_stmt(stmt) {
                return (ret, m.trace);
            }
        }
        match &block.term {
            FlatTerm::Jump { target } => cur = *target,
            FlatTerm::Branch {
                cond,
                then_target,
                else_target,
                ..
            } => {
                cur = if m.eval_expr(cond) != 0 {
                    *then_target
                } else {
                    *else_target
                };
            }
            FlatTerm::Switch {
                selector,
                cases,
                default,
                fallback_stmt,
                ..
            } => {
                let val = m.eval_expr(selector);
                if let Some(case) = cases.iter().find(|c| c.values.contains(&val)) {
                    cur = case.target;
                } else if let Some(target) = default {
                    cur = *target;
                } else if let Some(stmt) = fallback_stmt {
                    let ret = m.exec_simple_stmt(stmt).unwrap_or(None);
                    return (ret, m.trace);
                } else {
                    panic!("switch value {val} matched no arm");
                }
            }
            FlatTerm::Return { value, .. } => {
                return (value.as_ref().map(|expr| m.eval_expr(expr)), m.trace);
            }
            FlatTerm::Leave { stmt } => {
                let ret = m.exec_simple_stmt(stmt).unwrap_or(None);
                return (ret, m.trace);
            }
            FlatTerm::Trap { stmt } => {
                let ret = stmt.as_ref().and_then(|s| m.exec_simple_stmt(s)).flatten();
                return (ret, m.trace);
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Flow {
    Done,
    Break,
    Continue,
    Goto(String),
    Return(Option<i64>),
}

fn find_label_pos(stmts: &[PreHirStmt], label: &str) -> Option<usize> {
    stmts
        .iter()
        .position(|s| matches!(s, PreHirStmt::Label(name) if name == label))
}

fn contains_label(stmts: &[PreHirStmt], label: &str) -> bool {
    stmts.iter().any(|s| match s {
        PreHirStmt::Label(name) => name == label,
        PreHirStmt::Block(b)
        | PreHirStmt::While { body: b, .. }
        | PreHirStmt::DoWhile { body: b, .. } => contains_label(b, label),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_label(then_body, label) || contains_label(else_body, label),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| contains_label(&c.body, label)) || contains_label(default, label)
        }
        _ => false,
    })
}

fn exec_seq(m: &mut Machine, stmts: &[PreHirStmt], start: usize) -> Flow {
    let mut i = start;
    while i < stmts.len() {
        m.tick();
        let flow = exec_stmt(m, &stmts[i]);
        match flow {
            Flow::Done => i += 1,
            Flow::Goto(ref label) => {
                if let Some(pos) = find_label_pos(stmts, label) {
                    i = pos + 1;
                } else {
                    return flow;
                }
            }
            other => return other,
        }
    }
    Flow::Done
}

fn exec_stmt(m: &mut Machine, stmt: &PreHirStmt) -> Flow {
    match stmt {
        PreHirStmt::Label(_) => Flow::Done,
        PreHirStmt::Goto(label) => Flow::Goto(label.clone()),
        PreHirStmt::Break => Flow::Break,
        PreHirStmt::Continue => Flow::Continue,
        PreHirStmt::Return(value, _) => Flow::Return(value.as_ref().map(|expr| m.eval_expr(expr))),
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            let value = m.eval_expr(rhs);
            m.vars.insert(name.clone(), value);
            Flow::Done
        }
        PreHirStmt::Expr(expr, _) => {
            let _ = m.eval_expr(expr);
            Flow::Done
        }
        PreHirStmt::Block(body) => exec_seq(m, body, 0),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            let chosen = if m.eval_expr(cond) != 0 {
                then_body
            } else {
                else_body
            };
            exec_seq(m, chosen, 0)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            let val = m.eval_expr(expr);
            let arm = cases
                .iter()
                .find(|case| case.values.contains(&val))
                .map_or(default.as_slice(), |case| case.body.as_slice());
            match exec_seq(m, arm, 0) {
                Flow::Break => Flow::Done,
                other => other,
            }
        }
        PreHirStmt::While { cond, body, .. } => loop {
            m.tick();
            if m.eval_expr(cond) == 0 {
                return Flow::Done;
            }
            match exec_seq(m, body, 0) {
                Flow::Done | Flow::Continue => {}
                Flow::Break => return Flow::Done,
                Flow::Goto(label) if contains_label(body, &label) => {
                    if let Some(pos) = find_label_pos(body, &label) {
                        match exec_seq(m, body, pos + 1) {
                            Flow::Done | Flow::Continue => {}
                            Flow::Break => return Flow::Done,
                            other => return other,
                        }
                    } else {
                        return Flow::Goto(label);
                    }
                }
                other => return other,
            }
        },
        PreHirStmt::DoWhile { body, cond, .. } => loop {
            m.tick();
            match exec_seq(m, body, 0) {
                Flow::Done | Flow::Continue => {}
                Flow::Break => return Flow::Done,
                other => return other,
            }
            if m.eval_expr(cond) == 0 {
                return Flow::Done;
            }
        },
        other => panic!("unexpected statement in structured PreHIR: {other:?}"),
    }
}

fn eval_prehir(func: &PreHirFunction, inputs: &[(&str, i64)]) -> (Option<i64>, Vec<String>) {
    let mut m = Machine::new(inputs);
    match exec_seq(&mut m, &func.body, 0) {
        Flow::Return(value) => (value, m.trace),
        Flow::Done => (None, m.trace),
        other => panic!("unexpected top-level flow: {other:?}"),
    }
}

fn assert_emitted_matches(func: &FlatPreHirFunction, plan: HostPlan, cases: &[Vec<(&str, i64)>]) {
    let outcome = structure_flat_prehir_by_fcs_detailed(func, &FlatFcsConfig { plan });
    let prehir = match outcome {
        FlatFcsOutcome::Emitted { function, .. } => function,
        other => panic!("expected Emitted under {plan:?}, got {other:?}"),
    };
    validate_prehir_function(&prehir, IrInvariantSet::PREHIR_STAGE, "fcs_flat", 0)
        .unwrap_or_else(|report| panic!("invalid emitted PreHIR: {report:?}"));

    for inputs in cases {
        let want = eval_flat(func, inputs);
        let got = eval_prehir(&prehir, inputs);
        assert_eq!(
            got, want,
            "mismatch for {plan:?} on {inputs:?}: {:#?}",
            prehir.body
        );
    }
}

#[test]
fn straight_line_and_diamond_match_both_plans() {
    let straight = make_flat(
        "straight",
        vec![blk(
            0,
            vec![call_stmt("step", vec![c_i32(1)])],
            FlatTerm::Return {
                value: Some(c_i32(42)),
                origin: StmtOrigin::at(0x1000),
            },
        )],
        Vec::new(),
        Vec::new(),
    );
    for plan in [HostPlan::OnePass, HostPlan::AllGotos] {
        assert_emitted_matches(&straight, plan, &[vec![]]);
    }

    let diamond = make_flat(
        "diamond",
        vec![
            blk(
                0,
                vec![call_stmt("entry", vec![var("p")])],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Ne, var("p"), c_i32(0)),
                    origin: StmtOrigin::at(0x1000),
                    then_target: BlockId(1),
                    else_target: BlockId(2),
                },
            ),
            blk(
                1,
                vec![call_stmt("then", vec![]), assign("res", c_i32(10))],
                FlatTerm::Jump { target: BlockId(3) },
            ),
            blk(
                2,
                vec![call_stmt("else", vec![]), assign("res", c_i32(20))],
                FlatTerm::Jump { target: BlockId(3) },
            ),
            blk(
                3,
                vec![call_stmt("join", vec![var("res")])],
                FlatTerm::Return {
                    value: Some(var("res")),
                    origin: StmtOrigin::at(0x1030),
                },
            ),
        ],
        vec![binding(0, "p", i32_ty(), 0), binding(1, "res", i32_ty(), 1)],
        vec![BindingId(0)],
    );
    for plan in [HostPlan::OnePass, HostPlan::AllGotos] {
        assert_emitted_matches(&diamond, plan, &[vec![("p", 0)], vec![("p", 1)]]);
    }
}

#[test]
fn natural_loops_and_entry_header_loop_match_flat_eval() {
    let natural = make_flat(
        "natural_loop",
        vec![
            blk(
                0,
                vec![assign("acc", c_i32(0))],
                FlatTerm::Jump { target: BlockId(1) },
            ),
            blk(
                1,
                Vec::new(),
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::SLt, var("i"), var("n")),
                    origin: StmtOrigin::at(0x1010),
                    then_target: BlockId(2),
                    else_target: BlockId(3),
                },
            ),
            blk(
                2,
                vec![
                    call_stmt("iter", vec![var("i")]),
                    assign("acc", add(var("acc"), var("i"))),
                    assign("i", add(var("i"), c_i32(1))),
                ],
                FlatTerm::Jump { target: BlockId(1) },
            ),
            blk(
                3,
                Vec::new(),
                FlatTerm::Return {
                    value: Some(var("acc")),
                    origin: StmtOrigin::at(0x1030),
                },
            ),
        ],
        vec![
            binding(0, "i", i32_ty(), 0),
            binding(1, "n", i32_ty(), 1),
            binding(2, "acc", i32_ty(), 2),
        ],
        vec![BindingId(0), BindingId(1)],
    );

    let entry_loop = make_flat(
        "entry_header_loop",
        vec![
            blk(
                0,
                vec![
                    call_stmt("tick", vec![var("n")]),
                    assign("n", add(var("n"), c_i32(-1))),
                ],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::SGt, var("n"), c_i32(0)),
                    origin: StmtOrigin::at(0x1000),
                    then_target: BlockId(0),
                    else_target: BlockId(1),
                },
            ),
            blk(
                1,
                Vec::new(),
                FlatTerm::Return {
                    value: Some(var("n")),
                    origin: StmtOrigin::at(0x1010),
                },
            ),
        ],
        vec![binding(0, "n", i32_ty(), 0)],
        vec![BindingId(0)],
    );

    let cases: Vec<_> = (0..=5).map(|n| vec![("i", 0), ("n", n)]).collect();
    let entry_cases: Vec<_> = (0..=5).map(|n| vec![("n", n)]).collect();
    for plan in [HostPlan::OnePass, HostPlan::AllGotos] {
        assert_emitted_matches(&natural, plan, &cases);
        assert_emitted_matches(&entry_loop, plan, &entry_cases);
    }
}

#[test]
fn irreducible_two_entry_cycle_matches_both_plans() {
    let func = make_flat(
        "irreducible",
        vec![
            blk(
                0,
                vec![assign("steps", c_i32(0))],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Ne, var("start"), c_i32(0)),
                    origin: StmtOrigin::at(0x1000),
                    then_target: BlockId(1),
                    else_target: BlockId(2),
                },
            ),
            blk(
                1,
                vec![
                    call_stmt("b1", vec![var("steps")]),
                    assign("steps", add(var("steps"), c_i32(1))),
                ],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::SLt, var("steps"), var("limit")),
                    origin: StmtOrigin::at(0x1010),
                    then_target: BlockId(2),
                    else_target: BlockId(3),
                },
            ),
            blk(
                2,
                vec![
                    call_stmt("b2", vec![var("steps")]),
                    assign("steps", add(var("steps"), c_i32(1))),
                ],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::SLt, var("steps"), var("limit")),
                    origin: StmtOrigin::at(0x1020),
                    then_target: BlockId(1),
                    else_target: BlockId(3),
                },
            ),
            blk(
                3,
                Vec::new(),
                FlatTerm::Return {
                    value: Some(var("steps")),
                    origin: StmtOrigin::at(0x1030),
                },
            ),
        ],
        vec![
            binding(0, "start", i32_ty(), 0),
            binding(1, "limit", i32_ty(), 1),
            binding(2, "steps", i32_ty(), 2),
        ],
        vec![BindingId(0), BindingId(1)],
    );

    let cases = vec![
        vec![("start", 0), ("limit", 1)],
        vec![("start", 0), ("limit", 4)],
        vec![("start", 1), ("limit", 1)],
        vec![("start", 1), ("limit", 5)],
    ];
    for plan in [HostPlan::OnePass, HostPlan::AllGotos] {
        assert_emitted_matches(&func, plan, &cases);
    }
}

#[test]
fn closed_switch_degenerate_switch_and_comparison_chain_dispatch() {
    let closed = make_flat(
        "closed_switch",
        vec![
            blk(
                0,
                Vec::new(),
                FlatTerm::Switch {
                    selector: var("x"),
                    origin: StmtOrigin::at(0x1000),
                    cases: vec![
                        FlatSwitchCase {
                            values: vec![1, 2],
                            target: BlockId(1),
                        },
                        FlatSwitchCase {
                            values: vec![3],
                            target: BlockId(2),
                        },
                    ],
                    default: Some(BlockId(3)),
                    fallback_stmt: None,
                },
            ),
            blk(
                1,
                vec![call_stmt("arm_a", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(1)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                2,
                vec![call_stmt("arm_b", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(2)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                3,
                vec![call_stmt("arm_d", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(3)),
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        vec![binding(0, "x", i32_ty(), 0)],
        vec![BindingId(0)],
    );
    let cases = vec![
        vec![("x", 0)],
        vec![("x", 1)],
        vec![("x", 2)],
        vec![("x", 3)],
    ];
    assert_emitted_matches(&closed, HostPlan::OnePass, &cases);

    // Closed switch where every case and default go to the same block must
    // collapse to a branch while keeping a side-effecting selector call.
    let degen = make_flat(
        "degen_switch",
        vec![
            blk(
                0,
                Vec::new(),
                FlatTerm::Switch {
                    selector: call_expr("sel", vec![var("x")]),
                    origin: StmtOrigin::at(0x1000),
                    cases: vec![FlatSwitchCase {
                        values: vec![1],
                        target: BlockId(1),
                    }],
                    default: Some(BlockId(1)),
                    fallback_stmt: None,
                },
            ),
            blk(
                1,
                vec![call_stmt("after", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(9)),
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        vec![binding(0, "x", i32_ty(), 0)],
        vec![BindingId(0)],
    );
    assert_emitted_matches(&degen, HostPlan::OnePass, &[vec![("x", 0)], vec![("x", 1)]]);

    // Comparison chain over unsigned 32-bit `k` folds into a `Switch` via
    // `fcs::dispatch`, using widths supplied directly by `FlatBinding`.
    let chain = make_flat(
        "dispatch_chain",
        vec![
            blk(
                0,
                Vec::new(),
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Eq, var("k"), c_u32(10)),
                    origin: StmtOrigin::at(0x1000),
                    then_target: BlockId(3),
                    else_target: BlockId(1),
                },
            ),
            blk(
                1,
                Vec::new(),
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Eq, var("k"), c_u32(20)),
                    origin: StmtOrigin::at(0x1010),
                    then_target: BlockId(4),
                    else_target: BlockId(2),
                },
            ),
            blk(
                2,
                Vec::new(),
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Eq, var("k"), c_u32(30)),
                    origin: StmtOrigin::at(0x1020),
                    then_target: BlockId(5),
                    else_target: BlockId(6),
                },
            ),
            blk(
                3,
                vec![call_stmt("k10", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(10)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                4,
                vec![call_stmt("k20", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(20)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                5,
                vec![call_stmt("k30", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(30)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                6,
                vec![call_stmt("other", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(0)),
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        vec![binding(0, "k", u32_ty(), 0)],
        vec![BindingId(0)],
    );
    let chain_cases = vec![
        vec![("k", 10)],
        vec![("k", 20)],
        vec![("k", 30)],
        vec![("k", 99)],
    ];
    let out = structure_flat_prehir_by_fcs(&chain, &FlatFcsConfig::default()).expect("emitted");
    assert!(
        out.body
            .iter()
            .any(|s| matches!(s, PreHirStmt::Switch { .. })),
        "expected dispatch chain to fold into Switch, got: {:#?}",
        out.body
    );
    assert_emitted_matches(&chain, HostPlan::OnePass, &chain_cases);
}

#[test]
fn open_switch_accepts_returning_fallback_and_rejects_non_returning_fallback() {
    let open = make_flat(
        "open_switch",
        vec![
            blk(
                0,
                Vec::new(),
                FlatTerm::Switch {
                    selector: var("x"),
                    origin: StmtOrigin::at(0x1000),
                    cases: vec![
                        FlatSwitchCase {
                            values: vec![0x1010],
                            target: BlockId(1),
                        },
                        FlatSwitchCase {
                            values: vec![0x1020],
                            target: BlockId(2),
                        },
                    ],
                    default: None,
                    fallback_stmt: Some(PreHirStmt::Block(Rc::new(vec![
                        call_stmt("indirect_miss", vec![var("x")]),
                        PreHirStmt::Return(Some(c_i32(-1)), StmtOrigin::NONE),
                    ]))),
                },
            ),
            blk(
                1,
                vec![call_stmt("hit1", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(1)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                2,
                vec![call_stmt("hit2", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(2)),
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        vec![binding(0, "x", i32_ty(), 0)],
        vec![BindingId(0)],
    );
    assert_emitted_matches(
        &open,
        HostPlan::OnePass,
        &[
            vec![("x", 0x1010)],
            vec![("x", 0x1020)],
            vec![("x", 0x9999)],
        ],
    );

    let mut bad_open = open;
    if let FlatTerm::Switch { fallback_stmt, .. } = &mut bad_open.blocks[0].term {
        *fallback_stmt = Some(call_stmt("missing_return", vec![]));
    }
    let outcome = structure_flat_prehir_by_fcs_detailed(&bad_open, &FlatFcsConfig::default());
    assert!(
        matches!(
            outcome,
            FlatFcsOutcome::Declined(FlatFcsDecline::UnsupportedOpenSwitchFallback {
                block: BlockId(0)
            })
        ),
        "unexpected outcome: {outcome:?}"
    );
    assert_eq!(outcome.reason(), "unsupported-open-switch-fallback");
}

#[test]
fn landing_pads_leave_trap_and_degenerate_branch_are_preserved() {
    let mut with_pad = make_flat(
        "with_pad",
        vec![
            blk(
                0,
                vec![call_stmt("main_path", vec![])],
                FlatTerm::Return {
                    value: Some(c_i32(0)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                1,
                vec![call_stmt("catch_handler", vec![])],
                FlatTerm::Leave {
                    stmt: PreHirStmt::Block(Rc::new(vec![
                        call_stmt("tail_abort", vec![]),
                        PreHirStmt::Return(Some(c_i32(-2)), StmtOrigin::NONE),
                    ])),
                },
            ),
        ],
        Vec::new(),
        Vec::new(),
    );
    with_pad.landing_pads = vec![BlockId(1)];
    let pad_label = block_label(with_pad.blocks[1].target_key);
    let emitted =
        structure_flat_prehir_by_fcs(&with_pad, &FlatFcsConfig::default()).expect("emitted");
    validate_prehir_function(&emitted, IrInvariantSet::PREHIR_STAGE, "fcs_flat", 0).unwrap();
    assert!(
        contains_label(&emitted.body, &pad_label),
        "expected landing pad label {pad_label} in {:#?}",
        emitted.body
    );

    let trap_some = make_flat(
        "trap_some",
        vec![blk(
            0,
            vec![call_stmt("before_trap", vec![])],
            FlatTerm::Trap {
                stmt: Some(call_stmt("halt", vec![])),
            },
        )],
        Vec::new(),
        Vec::new(),
    );
    assert_emitted_matches(&trap_some, HostPlan::OnePass, &[vec![]]);

    let trap_none = make_flat(
        "trap_none",
        vec![blk(
            0,
            vec![call_stmt("before_none", vec![])],
            FlatTerm::Trap { stmt: None },
        )],
        Vec::new(),
        Vec::new(),
    );
    assert_emitted_matches(&trap_none, HostPlan::OnePass, &[vec![]]);

    let degen_branch = make_flat(
        "degen_branch",
        vec![
            blk(
                0,
                Vec::new(),
                FlatTerm::Branch {
                    cond: call_expr("cond_effect", vec![var("p")]),
                    origin: StmtOrigin::at(0x1000),
                    then_target: BlockId(1),
                    else_target: BlockId(1),
                },
            ),
            blk(
                1,
                vec![call_stmt("after", vec![])],
                FlatTerm::Return {
                    value: Some(var("p")),
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        vec![binding(0, "p", i32_ty(), 0)],
        vec![BindingId(0)],
    );
    assert_emitted_matches(&degen_branch, HostPlan::OnePass, &[vec![("p", 7)]]);
}

#[test]
fn invalid_flat_input_is_declined_and_metadata_is_preserved() {
    let mut bad = make_flat(
        "bad",
        vec![blk(
            0,
            vec![PreHirStmt::Label("illegal".to_string())],
            FlatTerm::Return {
                value: None,
                origin: StmtOrigin::NONE,
            },
        )],
        Vec::new(),
        Vec::new(),
    );
    bad.return_type = NirType::Unknown;
    let outcome = structure_flat_prehir_by_fcs_detailed(&bad, &FlatFcsConfig::default());
    assert!(matches!(
        outcome,
        FlatFcsOutcome::Declined(FlatFcsDecline::InvalidInput(_))
    ));
    assert_eq!(outcome.reason(), "invalid-input");

    let mut p0 = binding(0, "a0", i32_ty(), 0);
    p0.origin = Some(NirBindingOrigin::ParamIndex(0));
    let mut func = make_flat(
        "meta",
        vec![blk(
            0,
            vec![assign("tmp", var("a0"))],
            FlatTerm::Return {
                value: Some(var("tmp")),
                origin: StmtOrigin::NONE,
            },
        )],
        vec![p0, binding(1, "tmp", i32_ty(), 1)],
        vec![BindingId(0)],
    );
    func.abi.calling_convention = CallingConvention::SystemVAmd64;
    func.abi.variadic_fixed_arity = Some(1);
    func.surface_return_type_name = Some("int".to_string());
    func.metadata
        .string_literal_addresses
        .insert("s0".to_string(), Some(0x5000));

    let out = structure_flat_prehir_by_fcs(&func, &FlatFcsConfig::default()).expect("emitted");
    assert_eq!(out.params.len(), 1);
    assert_eq!(out.params[0].name, "a0");
    assert_eq!(out.locals.len(), 1);
    assert_eq!(out.locals[0].name, "tmp");
    assert_eq!(out.calling_convention, CallingConvention::SystemVAmd64);
    assert_eq!(out.variadic_fixed_arity, Some(1));
    assert_eq!(out.surface_return_type_name.as_deref(), Some("int"));
    assert_eq!(
        func.metadata.string_literal_addresses.get("s0"),
        Some(&Some(0x5000))
    );
}

#[test]
fn short_circuit_side_effects_and_leave_call_guard_match_flat_eval() {
    // if (a && side_fx(b)) return 10; else return 20;
    let func = make_flat(
        "sc_side_fx",
        vec![
            blk(
                0,
                vec![],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Ne, var("a"), c_i32(0)),
                    origin: StmtOrigin::NONE,
                    then_target: BlockId(1),
                    else_target: BlockId(3),
                },
            ),
            blk(
                1,
                vec![],
                FlatTerm::Branch {
                    cond: cmp(
                        PreHirBinaryOp::Ne,
                        call_expr("side_fx", vec![var("b")]),
                        c_i32(0),
                    ),
                    origin: StmtOrigin::NONE,
                    then_target: BlockId(2),
                    else_target: BlockId(3),
                },
            ),
            blk(
                2,
                vec![],
                FlatTerm::Return {
                    value: Some(c_i32(10)),
                    origin: StmtOrigin::NONE,
                },
            ),
            blk(
                3,
                vec![],
                FlatTerm::Return {
                    value: Some(c_i32(20)),
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        vec![binding(0, "a", i32_ty(), 0), binding(1, "b", i32_ty(), 1)],
        vec![BindingId(0), BindingId(1)],
    );
    assert_emitted_matches(
        &func,
        HostPlan::OnePass,
        &[vec![("a", 0), ("b", 5)], vec![("a", 1), ("b", 5)]],
    );
    let emitted = structure_flat_prehir_by_fcs(&func, &FlatFcsConfig::default()).expect("emitted");
    assert!(
        format!("{:?}", emitted.body).contains("LogicalAnd"),
        "{:?}",
        emitted.body
    );

    // Tail call (FlatTerm::Leave) must never be copied even with empty body.
    let tail = make_flat(
        "tail_leave_once",
        vec![
            blk(
                0,
                vec![],
                FlatTerm::Branch {
                    cond: cmp(PreHirBinaryOp::Ne, var("a"), c_i32(0)),
                    origin: StmtOrigin::NONE,
                    then_target: BlockId(1),
                    else_target: BlockId(2),
                },
            ),
            blk(
                1,
                vec![call_stmt("left", vec![])],
                FlatTerm::Jump { target: BlockId(3) },
            ),
            blk(
                2,
                vec![call_stmt("right", vec![])],
                FlatTerm::Jump { target: BlockId(3) },
            ),
            blk(
                3,
                vec![],
                FlatTerm::Leave {
                    stmt: PreHirStmt::Return(Some(call_expr("tail_fn", vec![])), StmtOrigin::NONE),
                },
            ),
        ],
        vec![binding(0, "a", i32_ty(), 0)],
        vec![BindingId(0)],
    );
    assert_emitted_matches(&tail, HostPlan::OnePass, &[vec![("a", 0)], vec![("a", 1)]]);
    let tail_out = structure_flat_prehir_by_fcs(&tail, &FlatFcsConfig::default()).expect("emitted");
    assert_eq!(
        format!("{:?}", tail_out.body)
            .matches("\"tail_fn\"")
            .count(),
        1
    );
}
