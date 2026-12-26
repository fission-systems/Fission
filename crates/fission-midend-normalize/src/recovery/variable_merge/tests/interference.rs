//! Merging names must not change what a function does.

use super::super::apply_variable_merge_pass;
use super::super::copy_aliases::transitive_copy_aliases;
use crate::prelude::*;
use crate::{HashMap, HashSet};
use fission_midend_core::SWITCH_FALLTHROUGH_SENTINEL;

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

/// One step of a body laid out flat, so that `goto` can go anywhere.
enum Step<'a> {
    Set(&'a str, &'a PreHirExpr),
    See(&'a PreHirExpr),
    Return(&'a PreHirExpr),
    /// Goes to the target when the next choice is not taken.
    Unless(usize),
    /// Goes to the target when the next choice is taken.
    If(usize),
    /// Goes to the case two choices pick, or to the last target.
    Switch(Vec<usize>),
    Jump(usize),
}

/// The layout of a body: the steps, then where each label and pending jump is.
#[derive(Default)]
struct Layout<'a> {
    steps: Vec<Step<'a>>,
    labels: HashMap<&'a str, usize>,
    gotos: Vec<(usize, &'a str)>,
    /// Jumps of the innermost loop or switch still waiting for its end, and of
    /// the innermost loop for its next turn.
    breaks: Vec<Vec<usize>>,
    continues: Vec<Vec<usize>>,
}

impl<'a> Layout<'a> {
    fn here(&self) -> usize {
        self.steps.len()
    }

    /// Adds a jump whose target is filled in later.
    fn pending(&mut self, step: Step<'a>) -> usize {
        self.steps.push(step);
        self.steps.len() - 1
    }

    fn aim(&mut self, at: usize, target: usize) {
        match &mut self.steps[at] {
            Step::Unless(to) | Step::If(to) | Step::Jump(to) => *to = target,
            _ => panic!("not a jump"),
        }
    }

    fn list(&mut self, stmts: &'a [PreHirStmt]) {
        stmts.iter().for_each(|stmt| self.stmt(stmt));
    }

    fn stmt(&mut self, stmt: &'a PreHirStmt) {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => self.steps.push(Step::Set(name, rhs)),
            PreHirStmt::Expr(value, _) => self.steps.push(Step::See(value)),
            PreHirStmt::Return(Some(value), _) => self.steps.push(Step::Return(value)),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let to_else = self.pending(Step::Unless(0));
                self.list(then_body);
                let to_end = self.pending(Step::Jump(0));
                self.aim(to_else, self.here());
                self.list(else_body);
                self.aim(to_end, self.here());
            }
            PreHirStmt::While { body, .. } => self.repeat(body, None, false),
            PreHirStmt::DoWhile { body, .. } => self.repeat(body, None, true),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    self.stmt(init);
                }
                self.repeat(body, update.as_deref(), false);
            }
            PreHirStmt::Switch { cases, default, .. } => self.switch(cases, default),
            PreHirStmt::Label(label) => {
                self.labels.insert(label, self.here());
            }
            PreHirStmt::Goto(label) => {
                let at = self.pending(Step::Jump(0));
                self.gotos.push((at, label));
            }
            PreHirStmt::Break => {
                let at = self.pending(Step::Jump(0));
                self.breaks.last_mut().expect("in a loop").push(at);
            }
            PreHirStmt::Continue => {
                let at = self.pending(Step::Jump(0));
                self.continues.last_mut().expect("in a loop").push(at);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A loop: tested on the way in, or at the end if it is a `do`.
    fn repeat(&mut self, body: &'a [PreHirStmt], update: Option<&'a PreHirStmt>, do_while: bool) {
        let head = self.here();
        let test = (!do_while).then(|| self.pending(Step::Unless(0)));
        self.breaks.push(Vec::new());
        self.continues.push(Vec::new());
        self.list(body);
        let next = self.here();
        if let Some(update) = update {
            self.stmt(update);
        }
        self.steps.push(if do_while {
            Step::If(head)
        } else {
            Step::Jump(head)
        });
        let end = self.here();
        for at in test
            .into_iter()
            .chain(self.breaks.pop().unwrap_or_default())
        {
            self.aim(at, end);
        }
        for at in self.continues.pop().unwrap_or_default() {
            self.aim(at, next);
        }
    }

    /// A case runs into the next one only when it ends with the fall-through
    /// marker, as the printer writes it.
    fn switch(&mut self, cases: &'a [PreHirSwitchCase], default: &'a [PreHirStmt]) {
        let dispatch = self.pending(Step::Switch(Vec::new()));
        let mut targets = Vec::new();
        self.breaks.push(Vec::new());
        for body in cases.iter().map(|case| &case.body[..]).chain([default]) {
            targets.push(self.here());
            let falls = matches!(
                body.last(),
                Some(PreHirStmt::Goto(label)) if label == SWITCH_FALLTHROUGH_SENTINEL
            );
            self.list(&body[..body.len() - usize::from(falls)]);
            if !falls {
                let at = self.pending(Step::Jump(0));
                self.breaks.last_mut().expect("in a switch").push(at);
            }
        }
        let end = self.here();
        for at in self.breaks.pop().unwrap_or_default() {
            self.aim(at, end);
        }
        self.steps[dispatch] = Step::Switch(targets);
    }
}

fn layout(body: &[PreHirStmt]) -> Vec<Step<'_>> {
    let mut layout = Layout::default();
    layout.list(body);
    for (at, label) in std::mem::take(&mut layout.gotos) {
        let target = layout.labels[label];
        layout.aim(at, target);
    }
    layout.steps
}

/// `value` as a variable of type `ty` holds it.
fn held_in(ty: &NirType, value: i64) -> i64 {
    let (bits, signed) = match *ty {
        NirType::Int { bits, signed } => (bits, signed),
        NirType::Bool => (1, false),
        _ => return value,
    };
    let unused = 64 - bits;
    if signed {
        value << unused >> unused
    } else {
        ((value as u64) << unused >> unused) as i64
    }
}

/// Runs a body, taking branch `i` by bit `i` of `choices` and no branch once
/// they run out. Reading a name nothing was assigned to gives a value of its own,
/// so a run that depends on one shows it. A name holds as much of a value as its
/// declared type has room for.
struct Run {
    types: HashMap<String, NirType>,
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
            PreHirExpr::Cast { ty, expr } => held_in(ty, self.eval(expr)),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn assign(&mut self, name: &str, value: &PreHirExpr) {
        let value = held_in(&self.types[name], self.eval(value));
        self.values.insert(name.to_string(), value);
    }

    /// Runs until a return, the end, or `goto`s have gone back often enough.
    fn steps(&mut self, steps: &[Step<'_>]) {
        let (mut at, mut backward) = (0, 0);
        while let Some(step) = steps.get(at) {
            let target = match step {
                Step::Set(name, rhs) => {
                    self.assign(name, rhs);
                    None
                }
                Step::See(value) => {
                    self.seen.push(self.eval(value));
                    None
                }
                Step::Return(value) => return self.seen.push(self.eval(value)),
                Step::Unless(to) => (!self.choose()).then_some(*to),
                Step::If(to) => self.choose().then_some(*to),
                Step::Switch(to) => {
                    let pick = usize::from(self.choose()) + 2 * usize::from(self.choose());
                    Some(to[pick.min(to.len() - 1)])
                }
                Step::Jump(to) => Some(*to),
            };
            let next = target.unwrap_or(at + 1);
            backward += usize::from(next <= at);
            if backward > 12 {
                return;
            }
            at = next;
        }
    }
}

fn effects(func: &PreHirFunction, choices: u32) -> Vec<i64> {
    let types = func.locals.iter();
    let mut run = Run {
        types: types.map(|l| (l.name.clone(), l.ty.clone())).collect(),
        values: HashMap::default(),
        choices,
        seen: Vec::new(),
    };
    for local in &func.locals {
        if let Some(value) = &local.initializer {
            run.assign(&local.name, value);
        }
    }
    run.steps(&layout(&func.body));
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

const LABELS: [&str; 3] = ["L0", "L1", "L2"];

/// What a random body may hold where it is being written.
#[derive(Clone, Copy)]
struct Around {
    depth: usize,
    in_loop: bool,
}

/// A random body. Each label is placed at most once, where `labels` says it is
/// still free; a `goto` may name one that is placed later.
fn random_body(rng: &mut u64, around: Around, labels: &mut Vec<&str>) -> Vec<PreHirStmt> {
    let mut out = Vec::new();
    for _ in 0..2 + next(rng) % 4 {
        out.push(random_stmt(rng, around, labels));
    }
    out.extend(random_exit(rng, around.in_loop));
    out
}

fn random_stmt(rng: &mut u64, around: Around, labels: &mut Vec<&str>) -> PreHirStmt {
    let (a, b) = (NAMES[next(rng) % 5], NAMES[next(rng) % 5]);
    let inner = Around {
        depth: around.depth.saturating_sub(1),
        ..around
    };
    match next(rng) % 12 {
        0..=3 => set(a, var(b)),
        4 => set(a, constant(next(rng) as i64 % 100)),
        5 => set(a, plus(b, 1)),
        6 => see(a),
        7 if !labels.is_empty() => PreHirStmt::Label(labels.pop().expect("one left").into()),
        8 | 9 if around.depth > 0 => random_loop(rng, inner, labels),
        10 if around.depth > 0 => when(
            random_body(rng, inner, labels),
            random_body(rng, inner, labels),
        ),
        11 if around.depth > 0 => random_switch(rng, inner, labels),
        _ => see(b),
    }
}

fn random_loop(rng: &mut u64, around: Around, labels: &mut Vec<&str>) -> PreHirStmt {
    let inside = Around {
        in_loop: true,
        ..around
    };
    let body = random_body(rng, inside, labels).into();
    let (a, b) = (NAMES[next(rng) % 5], NAMES[next(rng) % 5]);
    match next(rng) % 3 {
        0 => PreHirStmt::While {
            origin: Default::default(),
            cond: choice(),
            body,
        },
        1 => PreHirStmt::DoWhile {
            origin: Default::default(),
            cond: choice(),
            body,
        },
        _ => PreHirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(set(a, var(b)))),
            cond: Some(choice()),
            update: Some(Box::new(set(b, plus(a, 1)))),
            body,
        },
    }
}

fn random_switch(rng: &mut u64, around: Around, labels: &mut Vec<&str>) -> PreHirStmt {
    let mut case = |rng: &mut u64| {
        let mut body = random_body(rng, around, labels);
        if next(rng) % 3 == 0 {
            body.push(PreHirStmt::Goto(SWITCH_FALLTHROUGH_SENTINEL.into()));
        }
        body.into()
    };
    let cases = (0..2)
        .map(|value| PreHirSwitchCase {
            values: vec![value],
            body: case(rng),
        })
        .collect();
    PreHirStmt::Switch {
        origin: Default::default(),
        expr: choice(),
        cases,
        default: case(rng),
    }
}

fn random_exit(rng: &mut u64, in_loop: bool) -> Option<PreHirStmt> {
    match next(rng) % 10 {
        0 => Some(give(NAMES[next(rng) % 5])),
        1 if in_loop => Some(PreHirStmt::Break),
        2 if in_loop => Some(PreHirStmt::Continue),
        3 => Some(PreHirStmt::Goto(LABELS[next(rng) % 3].into())),
        _ => None,
    }
}

/// A body that gives each name `start` of its own first.
fn random_function(rng: &mut u64, start: impl Fn(i64) -> i64) -> PreHirFunction {
    let starts = NAMES.iter().zip(1000..);
    let mut body: Vec<_> = starts.map(|(n, v)| set(n, constant(start(v)))).collect();
    let mut labels = LABELS.to_vec();
    let around = Around {
        depth: 2,
        in_loop: false,
    };
    body.extend(random_body(rng, around, &mut labels));
    // Every label a `goto` may name is somewhere.
    body.extend(
        labels
            .iter()
            .flat_map(|&label| [PreHirStmt::Label(label.into()), see(NAMES[next(rng) % 5])]),
    );
    function(&NAMES, body)
}

/// Random structured bodies whose names all start with values of their own.
#[test]
fn merging_never_changes_what_a_random_body_does() {
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut merged = 0;
    for _ in 0..3000 {
        let func = random_function(&mut rng, |value| value);
        merged += (assert_same_effects(func) < NAMES.len()) as usize;
    }
    eprintln!("{merged} of 3000 bodies had names merged");
    assert!(merged >= 300, "only {merged} bodies had names merged");
}

/// The same with each name a `bool`, a byte or 64 bits wide, and start values
/// that only a 64-bit name holds. The wide names are pointers and there is one
/// integer width: a range merge widens no integer into a pointer, so what is
/// left to tell the widths apart is the rules for copies.
#[test]
fn merging_never_changes_what_a_random_body_of_two_widths_does() {
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut merged = 0;
    for _ in 0..3000 {
        let mut func = random_function(&mut rng, |value| value << 32 | value);
        func.is_64bit = true;
        for local in &mut func.locals {
            local.ty = match next(&mut rng) % 3 {
                0 => BYTE,
                1 => NirType::Bool,
                _ => NirType::Ptr(Box::new(NirType::Unknown)),
            };
        }
        merged += (assert_same_effects(func) < NAMES.len()) as usize;
    }
    eprintln!("{merged} of 3000 bodies had names merged");
    assert!(merged >= 100, "only {merged} bodies had names merged");
}

/// A name reached through its address is written without being named.
#[test]
fn a_local_written_through_its_address_keeps_its_own_variable() {
    let address = PreHirExpr::AddressOfLocal("local_18".into());
    let call = PreHirExpr::Call {
        origin: None,
        target: "give".into(),
        args: vec![address],
        ty: INT,
    };
    let body = vec![
        set("local_18", constant(1)),
        set("xVar1", var("local_18")),
        PreHirStmt::Expr(call, Default::default()),
        give("xVar1"),
    ];
    let mut func = function(&["local_18", "xVar1"], body);
    func.locals[0].origin = Some(NirBindingOrigin::StackOffset(-0x18));
    apply_variable_merge_pass(&mut func);
    assert_eq!(func.locals.len(), 2, "{:#?}", func.body);
}

/// The declaration that stays must be wide enough for the name it takes in.
#[test]
fn a_declared_value_does_not_narrow_the_name_merged_into_it() {
    let body = vec![set("total", var("xVar1")), give("total")];
    let mut func = function(&["xVar1", "total"], body);
    func.locals[0].initializer = Some(constant(5));
    func.locals[1].ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    assert_eq!(assert_same_effects(func), 2);
}

const WIDE: NirType = NirType::Int {
    bits: 64,
    signed: false,
};

/// A value whose high half is not its low half's extension.
const WIDE_VALUE: i64 = 0x1_0000_0002;

fn wide_value() -> PreHirExpr {
    PreHirExpr::Const(WIDE_VALUE, WIDE)
}

/// `narrow = xVar0` with `xVar0` 64 bits wide and not read again, neither
/// declared with a value.
fn wide_value_copied_to(narrow: &str) -> PreHirFunction {
    let body = vec![
        set("xVar0", wide_value()),
        set(narrow, var("xVar0")),
        give(narrow),
    ];
    let mut func = function(&[narrow, "xVar0"], body);
    func.locals[1].ty = WIDE;
    func
}

/// The copy keeps the low half. A merge keeps one declaration's type, so one
/// variable would hold the whole value or cut the wide name's.
#[test]
fn a_copy_between_two_widths_keeps_both_variables() {
    for narrow in ["bVar3", "iVar3", "uVar3", "result"] {
        let func = wide_value_copied_to(narrow);
        let mut merged = func.clone();
        apply_variable_merge_pass(&mut merged);
        assert_eq!(merged.locals.len(), 2, "{narrow}: {:#?}", merged.body);
        assert_eq!(effects(&merged, 0), [2], "{narrow}: {:#?}", merged.body);
        assert_eq!(assert_same_effects(func), 2);
    }
}

/// What a narrow name took from a wide one is not the value that went in, so it
/// may not be written over it.
#[test]
fn a_value_back_from_a_narrow_name_is_not_the_original() {
    let body = vec![
        set("xVar1", wide_value()),
        set("uVar2", var("xVar1")),
        set("xVar3", var("uVar2")),
        see("xVar3"),
        see("xVar1"),
        set("xVar3", var("xVar1")),
        give("xVar3"),
    ];
    let mut func = function(&["xVar1", "uVar2", "xVar3"], body);
    func.locals[0].ty = WIDE;
    func.locals[2].ty = WIDE;
    assert_eq!(assert_same_effects(func), 3);
}

const BYTE: NirType = NirType::Int {
    bits: 8,
    signed: false,
};

/// A `bool` holds 0 or 1, so a byte that takes one in cannot share its
/// variable: the byte may be given more later.
#[test]
fn a_byte_copied_from_a_bool_keeps_its_own_variable() {
    let body = vec![
        set("bVar0", constant(1)),
        set("xVar1", var("bVar0")),
        when(vec![set("xVar1", var("xVar5"))], vec![]),
        give("xVar1"),
    ];
    let mut func = function(&["bVar0", "xVar1", "xVar5"], body);
    func.locals[0].ty = NirType::Bool;
    func.locals[1].ty = BYTE;
    func.locals[2].ty = BYTE;
    func.locals[2].initializer = Some(constant(7));
    let mut merged = func.clone();
    apply_variable_merge_pass(&mut merged);
    assert_eq!(effects(&merged, 1), [7], "{:#?}", merged.body);
    assert_same_effects(func);
}

/// A pointer is as wide as the target's addresses: a 32-bit name can take one
/// in on a 32-bit target only.
#[test]
fn a_pointer_merges_into_a_name_of_its_own_width() {
    for (is_64bit, names) in [(false, 1), (true, 2)] {
        let mut func = wide_value_copied_to("result");
        func.locals[1].ty = NirType::Ptr(Box::new(INT));
        func.is_64bit = is_64bit;
        apply_variable_merge_pass(&mut func);
        assert_eq!(func.locals.len(), names, "{:#?}", func.locals);
    }
}

/// `rax = xVar1` with `xVar1` declared as `rax`: one name would be declared as
/// itself.
#[test]
fn a_declared_value_does_not_come_to_read_its_own_name() {
    let body = vec![set("rax", var("xVar1")), give("rax")];
    let mut func = function(&["xVar1", "rax"], body);
    func.locals[0].initializer = Some(var("rax"));
    let mut merged = func.clone();
    apply_variable_merge_pass(&mut merged);
    assert_eq!(merged.locals.len(), 2, "{:#?}", merged.locals);
}

/// A register holds the caller's value whatever its processor calls it.
#[test]
fn a_register_of_any_processor_holds_the_callers_value() {
    for register in ["r4", "w19", "a0", "s3", "lr"] {
        let body = vec![
            set("xVar1", constant(1)),
            when(vec![see("xVar1"), give(register)], vec![]),
            set(register, var("xVar1")),
            give(register),
        ];
        let mut func = function(&[register, "xVar1"], body);
        apply_variable_merge_pass(&mut func);
        assert_eq!(func.locals.len(), 2, "{register}: {:#?}", func.body);
    }
}

/// Each label is reached only from the one after it, so every round of the walk
/// carries the write one `goto` further back. Past its cap the pass keeps the
/// names apart rather than go on.
#[test]
fn a_long_chain_of_backward_gotos_is_not_followed_without_bound() {
    let goto = |i: usize| PreHirStmt::Goto(format!("L{i}"));
    let label = |i: usize| PreHirStmt::Label(format!("L{i}"));
    let chain = |links: usize| {
        let mut body = vec![set("xVar1", constant(1)), set("xVar2", var("xVar1"))];
        body.push(goto(links));
        for i in 0..links {
            body.extend([label(i), see("xVar2")]);
            body.push(if i == 0 { give("xVar1") } else { goto(i - 1) });
        }
        body.extend([label(links), goto(links - 1)]);
        let mut func = function(&["xVar1", "xVar2"], body);
        apply_variable_merge_pass(&mut func);
        func.locals.len()
    };
    assert_eq!(chain(8), 1, "a short chain is followed to its end");
    assert_eq!(chain(80), 2, "a long one is not");
}

/// Which copies join depends on the order they are tried in, which is by name.
#[test]
fn copies_are_joined_in_the_order_of_their_names() {
    for base in 0..24 {
        let [a, b, c] = [0, 1, 2].map(|i| format!("xVar{}", base * 3 + i + 100));
        let copies: HashSet<(String, String)> = [(&a, &b), (&b, &a), (&b, &c), (&c, &b)]
            .into_iter()
            .map(|(x, y)| (x.clone(), y.clone()))
            .collect();
        let blocked = [(a.clone(), c.clone())].into_iter().collect();
        let func = function(&[&a, &b, &c], Vec::new());
        let barriers = HashSet::default();
        let aliases = transitive_copy_aliases(&copies, &func.locals, &barriers, &blocked, true);
        assert_eq!(aliases.len(), 1, "{aliases:?}");
        assert!(
            !aliases.contains_key(&c) && !aliases.values().any(|keep| keep == &c),
            "`{a}` and `{b}` join first: {aliases:?}"
        );
    }
}
