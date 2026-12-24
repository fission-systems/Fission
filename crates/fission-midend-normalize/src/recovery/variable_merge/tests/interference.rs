//! Merging names must not change what a function does.

use super::super::apply_variable_merge_pass;
use crate::HashMap;
use crate::prelude::*;

const INT: NirType = NirType::Int {
    bits: 32,
    signed: true,
};

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.into())
}

fn set(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.into()),
        rhs,
    }
}

fn plus(name: &str, n: i64) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(var(name)),
        rhs: Box::new(PreHirExpr::Const(n, INT)),
        ty: INT,
    }
}

fn constant(n: i64) -> PreHirExpr {
    PreHirExpr::Const(n, INT)
}

/// `see(x);`, the effect a run is judged by.
fn see(name: &str) -> PreHirStmt {
    PreHirStmt::Expr(var(name), Default::default())
}

fn give(name: &str) -> PreHirStmt {
    PreHirStmt::Return(Some(var(name)), Default::default())
}

/// The test of a branch or a loop: the interpreter takes the next choice.
fn choice() -> PreHirExpr {
    PreHirExpr::Const(1, NirType::Bool)
}

fn when(then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond: choice(),
        then_body: then_body.into(),
        else_body: else_body.into(),
    }
}

fn function(names: &[&str], body: Vec<PreHirStmt>) -> PreHirFunction {
    let binding = |name: &&str| PreHirBinding {
        name: name.to_string(),
        ty: INT,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::TempPreserved),
        initializer: None,
    };
    PreHirFunction {
        name: "f".into(),
        locals: names.iter().map(binding).collect(),
        return_type: INT,
        body,
        ..Default::default()
    }
}

#[derive(PartialEq)]
enum Flow {
    On,
    Break,
    Continue,
    Stop,
}

/// Runs a body, taking branch `i` by bit `i` of `choices` and no branch once
/// they run out. Reading a name nothing was assigned to gives a value of its own,
/// so a run that depends on one shows it.
struct Run {
    values: HashMap<String, i64>,
    choices: u32,
    seen: Vec<i64>,
}

impl Run {
    fn choose(&mut self) -> bool {
        let taken = self.choices & 1 == 1;
        self.choices >>= 1;
        taken
    }

    fn eval(&self, expr: &PreHirExpr) -> i64 {
        match expr {
            PreHirExpr::Var(name) => self.values.get(name).copied().unwrap_or(-1),
            PreHirExpr::Const(n, _) => *n,
            PreHirExpr::Binary { lhs, rhs, .. } => self.eval(lhs) + self.eval(rhs),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn list(&mut self, stmts: &[PreHirStmt]) -> Flow {
        for stmt in stmts {
            let flow = self.stmt(stmt);
            if flow != Flow::On {
                return flow;
            }
        }
        Flow::On
    }

    fn stmt(&mut self, stmt: &PreHirStmt) -> Flow {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let value = self.eval(rhs);
                self.values.insert(name.clone(), value);
            }
            PreHirStmt::Expr(value, _) => self.seen.push(self.eval(value)),
            PreHirStmt::Return(Some(value), _) => {
                self.seen.push(self.eval(value));
                return Flow::Stop;
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                return match self.choose() {
                    true => self.list(then_body),
                    false => self.list(else_body),
                };
            }
            PreHirStmt::While { body, .. } => {
                while self.choose() {
                    match self.list(body) {
                        Flow::Break => break,
                        Flow::Stop => return Flow::Stop,
                        _ => {}
                    }
                }
            }
            PreHirStmt::Break => return Flow::Break,
            PreHirStmt::Continue => return Flow::Continue,
            other => panic!("unexpected {other:?}"),
        }
        Flow::On
    }
}

fn effects(func: &PreHirFunction, choices: u32) -> Vec<i64> {
    let declared = func
        .locals
        .iter()
        .filter_map(|local| match &local.initializer {
            Some(PreHirExpr::Const(value, _)) => Some((local.name.clone(), *value)),
            _ => None,
        });
    let mut run = Run {
        values: declared.collect(),
        choices,
        seen: Vec::new(),
    };
    run.list(&func.body);
    run.seen
}

/// Runs the pass and requires every run to do what it did. Returns how many
/// names are left.
fn assert_same_effects(before: PreHirFunction) -> usize {
    let mut after = before.clone();
    apply_variable_merge_pass(&mut after);
    for choices in 0..1 << 10 {
        assert_eq!(
            effects(&after, choices),
            effects(&before, choices),
            "choices {choices:b}\nbefore {:#?}\nafter {:#?}",
            before.body,
            after.body
        );
    }
    after.locals.len()
}

/// The copy comes after the branch that overwrites its destination, and the
/// source is still read there (an allocator that reports a failure and returns
/// the null it got).
#[test]
fn a_destination_written_before_its_copy_keeps_its_own_variable() {
    let body = vec![
        set("rax", constant(7)),
        set("xVar4", var("rax")),
        when(
            vec![set("xVar3", constant(9)), see("xVar3"), give("xVar4")],
            vec![],
        ),
        set("xVar3", var("xVar4")),
        see("xVar3"),
        give("xVar4"),
    ];
    assert_same_effects(function(&["rax", "xVar3", "xVar4"], body));
}

/// Two names copied from one source are in no copy with each other, and each
/// pair a copy does join is harmless on its own.
#[test]
fn names_joined_only_through_a_third_are_compared() {
    let body = vec![
        set("xVar1", constant(1)),
        set("xVar2", var("xVar1")),
        set("xVar3", var("xVar1")),
        set("xVar2", plus("xVar2", 5)),
        see("xVar2"),
        give("xVar3"),
    ];
    assert_same_effects(function(&["xVar1", "xVar2", "xVar3"], body));
}

/// Copies that all hold the same value still become one name.
#[test]
fn a_chain_of_copies_is_still_one_variable() {
    let body = vec![
        set("xVar1", constant(1)),
        set("xVar2", var("xVar1")),
        set("xVar3", var("xVar2")),
        see("xVar1"),
        see("xVar2"),
        give("xVar3"),
    ];
    let names = ["xVar1", "xVar2", "xVar3"];
    assert_eq!(assert_same_effects(function(&names, body)), 1);
}

/// Lowering can leave a merged value unassigned on one way into a join. There
/// is nothing there to overwrite, so the register it copies elsewhere may
/// still stand for it. The register itself holds the caller's value from the
/// start and may not be overwritten.
#[test]
fn only_a_name_that_holds_a_value_can_be_overwritten() {
    let mut merged = function(
        &["rax", "xVar1"],
        vec![
            set("rax", constant(1)),
            when(vec![give("rax")], vec![]),
            when(vec![give("xVar1")], vec![]),
            set("rax", constant(2)),
            set("xVar1", var("rax")),
            give("xVar1"),
        ],
    );
    apply_variable_merge_pass(&mut merged);
    assert_eq!(merged.locals.len(), 1, "{:#?}", merged.body);

    let mut kept = function(
        &["rax", "xVar1"],
        vec![
            set("xVar1", constant(1)),
            when(vec![see("xVar1"), give("rax")], vec![]),
            set("rax", var("xVar1")),
            give("rax"),
        ],
    );
    apply_variable_merge_pass(&mut kept);
    assert_eq!(kept.locals.len(), 2, "{:#?}", kept.body);
}

/// A temporary declared with a value holds it from the start, so another name
/// may not be written over it before it is read.
#[test]
fn a_temporary_declared_with_a_value_can_be_overwritten() {
    let mut func = function(
        &["xVar1", "xVar2"],
        vec![
            set("xVar2", constant(1)),
            when(vec![see("xVar1"), give("xVar2")], vec![]),
            set("xVar2", var("xVar1")),
            give("xVar2"),
        ],
    );
    func.locals[0].initializer = Some(constant(5));
    assert_eq!(assert_same_effects(func), 2);
}

/// Forty loops inside each other, each body setting the names equal again
/// before it enters the next, so every level has something new to find on every
/// visit. Each level may cost a few passes, but not twice as many for every
/// level around it.
#[test]
fn deeply_nested_loops_are_not_walked_exponentially() {
    let equal = || {
        [
            set("xVar1", constant(1)),
            set("xVar2", var("xVar1")),
            set("xVar3", var("xVar1")),
        ]
    };
    let mut body = vec![see("xVar3"), set("xVar1", constant(2))];
    for _ in 0..40 {
        let mut level = equal().to_vec();
        level.push(PreHirStmt::While {
            origin: Default::default(),
            cond: choice(),
            body: body.into(),
        });
        body = level;
    }
    let mut outer = equal().to_vec();
    outer.extend(body);
    outer.push(give("xVar2"));
    // The innermost loop writes `xVar1` while `xVar3` is still to be read,
    // which only a walk that goes round it finds.
    let func = function(&["xVar1", "xVar2", "xVar3"], outer);
    assert_eq!(assert_same_effects(func), 3);
}

/// The name copied away is the one declared with the value, and the other one
/// has the higher priority as a name.
#[test]
fn a_merge_keeps_the_value_a_name_was_declared_with() {
    let body = vec![set("total", var("xVar1")), give("total")];
    let mut func = function(&["xVar1", "total"], body);
    func.locals[0].initializer = Some(constant(5));
    assert_eq!(assert_same_effects(func), 1);
}

/// One variable has one declaration: the second value would be gone.
#[test]
fn two_names_declared_with_values_stay_two_variables() {
    let body = vec![see("xVar1"), set("total", var("xVar1")), give("total")];
    let mut func = function(&["total", "xVar1"], body);
    func.locals[0].initializer = Some(constant(5));
    func.locals[1].initializer = Some(constant(7));
    assert_eq!(assert_same_effects(func), 2);
}

/// The declaration runs before the body, so it overwrites the value a register
/// arrives with.
#[test]
fn a_declared_value_overwrites_what_a_register_arrives_with() {
    let body = vec![
        when(vec![see("rax"), give("xVar1")], vec![]),
        set("rax", var("xVar1")),
        give("rax"),
    ];
    let mut func = function(&["rax", "xVar1"], body);
    func.locals[1].initializer = Some(constant(5));
    assert_eq!(assert_same_effects(func), 2);
}

fn next(rng: &mut u64) -> usize {
    *rng ^= *rng << 13;
    *rng ^= *rng >> 7;
    *rng ^= *rng << 17;
    (*rng >> 11) as usize
}

const NAMES: [&str; 5] = ["rax", "xVar1", "xVar2", "xVar3", "xVar4"];

fn random_body(rng: &mut u64, depth: usize, in_loop: bool) -> Vec<PreHirStmt> {
    let mut out = Vec::new();
    for _ in 0..2 + next(rng) % 4 {
        let (a, b) = (NAMES[next(rng) % 5], NAMES[next(rng) % 5]);
        out.push(match next(rng) % 10 {
            0..=3 => set(a, var(b)),
            4 => set(a, constant(next(rng) as i64 % 100)),
            5 => set(a, plus(b, 1)),
            6 | 7 => see(a),
            8 if depth > 0 => when(
                random_body(rng, depth - 1, in_loop),
                random_body(rng, depth - 1, in_loop),
            ),
            9 if depth > 0 => PreHirStmt::While {
                origin: Default::default(),
                cond: choice(),
                body: random_body(rng, depth - 1, true).into(),
            },
            _ => see(b),
        });
    }
    out.extend(random_exit(rng, in_loop));
    out
}

fn random_exit(rng: &mut u64, in_loop: bool) -> Option<PreHirStmt> {
    match next(rng) % 8 {
        0 => Some(give(NAMES[next(rng) % 5])),
        1 if in_loop => Some(PreHirStmt::Break),
        2 if in_loop => Some(PreHirStmt::Continue),
        _ => None,
    }
}

/// Random structured bodies whose names all start with values of their own.
#[test]
fn merging_never_changes_what_a_random_body_does() {
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut merged = 0;
    for _ in 0..1500 {
        let starts = NAMES.iter().zip(1000..);
        let mut body: Vec<_> = starts.map(|(n, v)| set(n, constant(v))).collect();
        body.extend(random_body(&mut rng, 2, false));
        merged += (assert_same_effects(function(&NAMES, body)) < NAMES.len()) as usize;
    }
    eprintln!("{merged} of 1500 bodies had names merged");
    assert!(merged >= 300, "only {merged} bodies had names merged");
}
