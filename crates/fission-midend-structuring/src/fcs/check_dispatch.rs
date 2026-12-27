//! The check of a dispatch (ADR 0038, the Case row): a `switch` in the view
//! sends every value of its selector where the original blocks send it.
//!
//! [`dispatch`](super::dispatch) finds the `switch` by dividing sets of values.
//! This runs single values: from the dispatching block, through the original
//! comparisons and tables, until control leaves the blocks the view folded away.
//!
//! That proves the `switch` right for every value because of what a block may
//! ask ([`Kind`]): whether the selector, moved by a constant, compares in some
//! way with a constant, and any combination of such answers. Each answer changes
//! at a few values only, its turns. The run that finds them has them all, and
//! between two turns all values go one way, so the turns and their neighbours
//! are every kind of value there is. A block that asks anything else, such as
//! for the low byte of a wider selector, is refused.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

use fission_midend_core::ir::NirType;
use fission_midend_prehir::util::expr_type;
use fission_midend_prehir::{
    PreHirBinaryOp as Op, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};

use super::cfg::Term;
use super::check_view::Places;
use super::dispatch::{Original, Readers, Widths};
use super::emit::CaseTable;
use super::view::{HostTerm, View};
use crate::guarded_tail_pure::count_var_reads_expr;

fn width(ty: &NirType) -> Option<(u32, bool)> {
    match ty {
        NirType::Int { bits, signed } if (1..=64).contains(bits) => Some((*bits, *signed)),
        NirType::Bool => Some((1, false)),
        _ => None,
    }
}

/// The low `bits` of `value`, extended to 64.
fn extended(value: u64, (bits, signed): (u32, bool)) -> u64 {
    let unused = 64 - bits;
    match signed {
        true => (((value << unused) as i64) >> unused) as u64,
        false => (value << unused) >> unused,
    }
}

fn type_bits(expr: &PreHirExpr) -> Option<u32> {
    width(&expr_type(expr)).map(|(bits, _)| bits)
}

/// Whether `a op b`, on values `bits` wide.
fn compared(op: Op, (a, b): (u64, u64), bits: u32) -> Option<bool> {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let [low_a, low_b] = [a, b].map(|v| extended(v, (bits, false)));
    let [signed_a, signed_b] = [a, b].map(|v| extended(v, (bits, true)) as i64);
    let (unsigned, signed) = (low_a.cmp(&low_b), signed_a.cmp(&signed_b));
    Some(match op {
        Op::Eq => unsigned == Equal,
        Op::Ne => unsigned != Equal,
        Op::Lt => unsigned == Less,
        Op::Le => unsigned != Greater,
        Op::Gt => unsigned == Greater,
        Op::Ge => unsigned != Less,
        Op::SLt => signed == Less,
        Op::SLe => signed != Greater,
        Op::SGt => signed == Greater,
        Op::SGe => signed != Less,
        _ => return None,
    })
}

/// How a value depends on the selector. Values are counted round, in as many
/// bits as the selector has.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Not at all.
    Same,
    /// It is the selector and an amount that changes at turns only, by a
    /// multiple of the number of values the selector has.
    Moved,
    /// It changes at turns only.
    Level,
    /// In some other way.
    Other,
}

/// The widths at which a value was made from the selector.
#[derive(Clone, Copy)]
struct Read {
    /// The fewest bits it was cut to or compared at.
    least: u32,
    /// A value without a type was made wider.
    is_widened: bool,
}

impl Read {
    const NOT: Read = Read {
        least: 64,
        is_widened: false,
    };

    fn and(self, other: Read) -> Read {
        Read {
            least: self.least.min(other.least),
            is_widened: self.is_widened || other.is_widened,
        }
    }

    fn at(bits: u32) -> Read {
        Read {
            least: bits,
            is_widened: false,
        }
    }
}

/// A value of which only the low `known` bits are.
#[derive(Clone, Copy)]
struct Part {
    value: u64,
    known: u32,
    /// The value has these bits only, but nothing says how it is extended.
    is_untyped: bool,
    /// It is a variable as it stands, declared this wide.
    declared: Option<u32>,
    /// It is the answer of a comparison, 0 or 1.
    is_answer: bool,
    kind: Kind,
    read: Read,
}

impl Part {
    fn whole(value: u64) -> Part {
        Part {
            value,
            known: 64,
            is_untyped: false,
            declared: None,
            is_answer: false,
            kind: Kind::Same,
            read: Read::NOT,
        }
    }

    /// The value, when its low `bits` say it all.
    fn low(self, bits: u32) -> Option<u64> {
        (self.known >= bits).then_some(self.value)
    }

    /// An answer made from `self` and `other`.
    fn answer(self, other: Part, kind: Kind, is_yes: bool) -> Part {
        Part {
            kind,
            is_answer: true,
            read: self.read.and(other.read),
            ..Part::whole(u64::from(is_yes))
        }
    }
}

/// An evaluation with the selector fixed.
struct Machine<'a> {
    widths: &'a Widths,
    selector: &'a PreHirExpr,
    value: u64,
    /// How wide the selector is.
    bits: u32,
    /// How a selector without a type is extended when it is made wider.
    extends_sign: bool,
    /// Where answers change, when that is asked for.
    turns: Option<RefCell<Vec<u64>>>,
    /// The selector was assigned on the way: reading it gives what it holds now.
    is_past: bool,
    /// What each variable the dispatching block assigned holds, if that is
    /// known.
    known: HashMap<&'a str, Option<Part>>,
    /// The same for the folded block that is run now, in order. What it assigns
    /// no other block reads ([`Readers::is_droppable`]), so it ends with it.
    own: Vec<(&'a str, Option<Part>)>,
}

impl<'a> Machine<'a> {
    /// How wide the host declares a variable. Nothing else says it: a constant
    /// it is compared with, a cast of it or a sum may be of a part of it.
    fn declared(&self, name: &str) -> Option<u32> {
        let bits = self.widths.get(name).copied();
        bits.filter(|bits| (1..=64).contains(bits))
    }

    /// What the variable `name` holds once `part` is assigned to it.
    fn stored(&self, name: &str, part: Part) -> Option<Part> {
        if part.is_answer {
            return Some(part);
        }
        let bits = self.declared(name)?;
        let mut part = self.widened(part, bits);
        part.declared = Some(bits);
        if part.known >= bits {
            (part.known, part.is_untyped) = (bits, bits < 64);
            if part.kind == Kind::Moved {
                part.read.least = part.read.least.min(bits);
            }
        }
        Some(part)
    }

    /// What reading `expr` gives because the selector is fixed: `expr` is the
    /// selector up to the sign of the cast around it, or the `x` of `(uint)x`,
    /// of which that cast says the low bits only.
    fn fixed(&self, expr: &PreHirExpr) -> Option<Part> {
        if self.is_past {
            return None;
        }
        let same_width = |a: &NirType, b: &NirType| {
            width(a).map(|(bits, _)| bits) == width(b).map(|(bits, _)| bits)
        };
        let is_selector = match (expr, self.selector) {
            _ if expr == self.selector => true,
            (PreHirExpr::Var(name), PreHirExpr::Cast { ty, expr: same }) if **same == *expr => {
                let ((cast, _), declared) = (width(ty)?, self.declared(name)?);
                return Some(Part {
                    known: cast.min(declared),
                    is_untyped: declared <= cast && declared < 64,
                    declared: Some(declared),
                    kind: Kind::Moved,
                    read: Read {
                        least: declared,
                        ..Read::NOT
                    },
                    ..Part::whole(self.value)
                });
            }
            (
                PreHirExpr::Cast { ty, expr },
                PreHirExpr::Cast {
                    ty: own,
                    expr: same,
                },
            ) => same_width(ty, own) && expr == same,
            (PreHirExpr::Cast { ty, expr }, other) => {
                **expr == *other && same_width(ty, &expr_type(other))
            }
            _ => false,
        };
        let part = || match width(&expr_type(expr)) {
            Some(as_type) => Part::whole(extended(self.value, as_type)),
            None => Part {
                known: self.bits,
                is_untyped: self.bits < 64,
                declared: Some(self.bits),
                ..Part::whole(self.value)
            },
        };
        is_selector.then(|| Part {
            kind: Kind::Moved,
            ..part()
        })
    }

    /// Answers about `part` change where it is one of `at`.
    fn turn(&self, part: Part, at: impl IntoIterator<Item = u64>) {
        if let (Some(turns), Kind::Moved) = (&self.turns, part.kind) {
            let moved_by = part.value.wrapping_sub(self.value);
            let at = at.into_iter().map(|v| v.wrapping_sub(moved_by));
            turns.borrow_mut().extend(at);
        }
    }

    /// The low bits of `part`, which are known, as a value of this type.
    fn typed(&self, part: Part, (bits, signed): (u32, bool)) -> Part {
        // It goes round at zero, and signed at the other end.
        self.turn(part, [0, 1 << (bits - 1)]);
        Part {
            value: extended(part.value, (bits, signed)),
            known: 64,
            is_untyped: false,
            declared: None,
            ..part
        }
    }

    /// A value without a type, made wider when it has fewer than `bits`.
    fn widened(&self, mut part: Part, bits: u32) -> Part {
        if part.is_untyped && part.known < bits {
            part = self.typed(part, (part.known, self.extends_sign));
            part.read.is_widened = true;
        }
        part
    }

    fn cast(&self, part: Part, (bits, signed): (u32, bool)) -> Part {
        let mut part = self.widened(part, bits);
        if part.known < bits {
            return part;
        }
        if part.kind == Kind::Moved {
            part.read.least = part.read.least.min(bits);
        }
        self.typed(part, (bits, signed))
    }

    fn eval(&self, expr: &PreHirExpr) -> Option<Part> {
        if let Some(fixed) = self.fixed(expr) {
            return Some(fixed);
        }
        match expr {
            PreHirExpr::Const(value, _) => Some(Part::whole(*value as u64)),
            PreHirExpr::Var(name) => {
                let own = self.own.iter().rev().find(|(own, _)| own == name);
                match own {
                    Some(&(_, value)) => value,
                    None => *self.known.get(name.as_str())?,
                }
            }
            PreHirExpr::Cast { ty, expr } => {
                let mut part = self.cast(self.eval(expr)?, width(ty)?);
                part.declared = None;
                Some(part)
            }
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => {
                let holds = self.holds(expr)?;
                Some(holds.answer(holds, holds.kind, holds.value == 0))
            }
            PreHirExpr::Binary { op, lhs, rhs, ty } => match op {
                Op::Add | Op::Sub | Op::And | Op::Or => self.arithmetic(*op, (lhs, rhs), width(ty)),
                _ => self.test(*op, lhs, rhs),
            },
            _ => None,
        }
    }

    /// Whether `cond` is not zero, as 1 or 0.
    fn holds(&self, cond: &PreHirExpr) -> Option<Part> {
        let part = self.eval(cond)?;
        let is_zero = Part::whole(0);
        self.compare(Op::Ne, (part, is_zero), 64)
    }

    /// What a table is asked for. A value without a type is as `case` prints it.
    fn index(&self, expr: &PreHirExpr) -> Option<Part> {
        let part = self.eval(expr)?;
        let whole = match part.is_untyped {
            true => self.typed(part, (part.known, part.known >= 32)),
            false => part,
        };
        whole.low(64).map(|_| whole)
    }

    /// The bits of what a comparison compares, when it says them.
    fn bits_compared(&self, lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<u32> {
        match (type_bits(lhs), type_bits(rhs)) {
            (Some(x), Some(y)) if x != y => None,
            (None, None) => [lhs, rhs].iter().find_map(|side| match side {
                PreHirExpr::Var(name) => self.declared(name),
                _ => None,
            }),
            (x, y) => x.or(y),
        }
    }

    /// `a op b` as a value of type `ty`. The low bits of a result need no more
    /// than those of the operands; for the others an operand is made as wide as
    /// the result before, not after. How wide a result without a type is, is not
    /// known, so only its low bits are.
    fn arithmetic(
        &self,
        op: Op,
        (lhs, rhs): (&PreHirExpr, &PreHirExpr),
        ty: Option<(u32, bool)>,
    ) -> Option<Part> {
        use Kind::{Level, Moved, Other, Same};
        let operand = |expr| {
            let part = self.eval(expr)?;
            Some(ty.map_or(part, |(bits, _)| self.widened(part, bits)))
        };
        let (a, b) = (operand(lhs)?, operand(rhs)?);
        let value = match op {
            Op::Add => a.value.wrapping_add(b.value),
            Op::Sub => a.value.wrapping_sub(b.value),
            Op::And => a.value & b.value,
            _ => a.value | b.value,
        };
        let kind = match (a.kind, b.kind) {
            (Same, Same) => Same,
            (Same | Level, Same | Level) => Level,
            (Moved, Same) if matches!(op, Op::Add | Op::Sub) => Moved,
            (Same, Moved) if op == Op::Add => Moved,
            _ => Other,
        };
        let result = Part {
            value,
            known: a.known.min(b.known),
            is_untyped: false,
            declared: None,
            is_answer: false,
            kind,
            read: a.read.and(b.read),
        };
        Some(ty.map_or(result, |ty| self.cast(result, ty)))
    }

    /// `a op b` on values `bits` wide.
    fn compare(&self, op: Op, (a, b): (Part, Part), bits: u32) -> Option<Part> {
        use Kind::{Level, Moved, Other, Same};
        // A variable compared as it stands is compared whole.
        let is_whole = |part: Part| part.declared.is_none_or(|declared| declared == bits);
        if !is_whole(a) || !is_whole(b) {
            return None;
        }
        let is_yes = compared(op, (a.low(bits)?, b.low(bits)?), bits)?;
        let kind = match (a.kind, b.kind) {
            (Same, Same) => Same,
            (Same | Level, Same | Level) => Level,
            (Moved, Same) | (Same, Moved) => Level,
            _ => Other,
        };
        let ends = [0, 1 << (bits - 1)];
        self.turn(a, ends.into_iter().chain([b.value]));
        self.turn(b, ends.into_iter().chain([a.value]));
        let mut answer = a.answer(b, kind, is_yes);
        if a.kind == Moved || b.kind == Moved {
            answer.read = answer.read.and(Read::at(bits));
        }
        Some(answer)
    }

    fn test(&self, op: Op, lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<Part> {
        if let Op::LogicalAnd | Op::LogicalOr = op {
            let (a, b) = (self.holds(lhs)?, self.holds(rhs)?);
            let is_yes = match op {
                Op::LogicalAnd => a.value & b.value,
                _ => a.value | b.value,
            };
            let kind = match (a.kind, b.kind) {
                (Kind::Same, Kind::Same) => Kind::Same,
                (Kind::Other, _) | (_, Kind::Other) => Kind::Other,
                _ => Kind::Level,
            };
            return Some(a.answer(b, kind, is_yes != 0));
        }
        let bits = self.bits_compared(lhs, rhs)?;
        self.compare(op, (self.eval(lhs)?, self.eval(rhs)?), bits)
    }

    /// Run one statement: the variable it assigns and the value. `None` when it
    /// is not an assignment to a variable.
    fn step(&mut self, stmt: &'a PreHirStmt) -> Option<(&'a str, Option<Part>)> {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
        else {
            return None;
        };
        let value = self.eval(rhs).and_then(|part| self.stored(name, part));
        self.is_past |= count_var_reads_expr(self.selector, name) > 0;
        Some((name, value))
    }
}

/// Where a value leaves a block, and in the end the dispatch.
#[derive(Debug, PartialEq, Eq)]
enum Exit {
    By(usize, usize),
    /// A table without a `default` does not list it: the host proved that the
    /// selector never has it.
    Never,
}

/// The selector of a dispatch.
#[derive(Clone, Copy)]
struct Selector<'a> {
    expr: &'a PreHirExpr,
    bits: u32,
    /// How it is extended when it is made wider, if it has no type.
    extends_sign: bool,
}

/// The dispatch at node `at`, which is block `root`.
pub(super) struct DispatchCheck<'a> {
    pub from: Original<'a>,
    pub view: &'a View,
    pub places: &'a Places,
    pub readers: &'a Readers<'a>,
    pub root: usize,
    pub at: usize,
}

impl<'a> DispatchCheck<'a> {
    fn is_folded(&self, (from, to): (usize, usize)) -> bool {
        !self.from.own.contains_key(&(from, to)) && self.places.is_absent(to)
    }

    /// The folded blocks, each entered from one block of the dispatch only.
    fn folded(&self) -> Result<Vec<usize>, String> {
        let cfg = self.from.cfg;
        let mut region = vec![self.root];
        let mut next = 0;
        while let Some(&b) = region.get(next) {
            next += 1;
            for to in cfg.term(b).targets() {
                if !self.is_folded((b, to)) {
                    continue;
                }
                if *cfg.pred(to) != [b] {
                    return Err(format!("folded block {to} has another way in"));
                }
                region.push(to);
            }
        }
        Ok(region.split_off(1))
    }

    /// The machine at the end of the dispatching block: `value` is what the
    /// selector holds there.
    fn dispatching(
        &self,
        selector: Selector<'a>,
        value: u64,
        turns: Option<RefCell<Vec<u64>>>,
    ) -> Machine<'a> {
        let mut machine = Machine {
            widths: self.from.widths,
            selector: selector.expr,
            value,
            bits: selector.bits,
            extends_sign: selector.extends_sign,
            turns,
            is_past: false,
            known: HashMap::new(),
            own: Vec::new(),
        };
        for stmt in &self.from.tables.bodies[self.root] {
            match machine.step(stmt) {
                Some((name, value)) if !machine.is_past => {
                    machine.known.insert(name, value);
                }
                _ => {
                    machine.is_past = false;
                    machine.known.clear();
                }
            }
        }
        machine
    }

    /// What block `b` decides by: the answer of a comparison, or what its table
    /// is asked for.
    fn decision(&self, b: usize, machine: &Machine) -> Option<Part> {
        match self.from.tables.terms[b].as_ref()? {
            HostTerm::Cond(cond, _) => machine.holds(cond),
            HostTerm::Switch(expr, _) => machine.index(expr),
            _ => None,
        }
    }

    /// Where control leaves block `b`, or `None` when that cannot be told.
    fn exit_of_block(&self, b: usize, machine: &Machine) -> Option<Exit> {
        let decision = self.decision(b, machine)?.value;
        let tables = self.from.tables;
        match (self.from.cfg.term(b), tables.terms[b].as_ref()?) {
            (Term::Cond(t, f), HostTerm::Cond(..)) => {
                Some(Exit::By(b, if decision != 0 { t } else { f }))
            }
            (Term::Switch(_), HostTerm::Switch(expr, _)) => {
                let bits = match expr {
                    PreHirExpr::Var(name) => machine.declared(name)?,
                    _ => type_bits(expr).unwrap_or(machine.bits),
                };
                let to = sent_by(tables.cases[b].as_ref()?, decision, bits)?;
                Some(to.map_or(Exit::Never, |to| Exit::By(b, to)))
            }
            _ => None,
        }
    }

    /// Follow `value` until it leaves.
    fn exit_of(&self, selector: Selector<'a>, value: u64) -> Option<Exit> {
        let mut machine = self.dispatching(selector, value, None);
        let mut b = self.root;
        loop {
            let exit = self.exit_of_block(b, &machine)?;
            match exit {
                Exit::By(_, to) if self.is_folded((b, to)) => b = to,
                _ => return Some(exit),
            }
            machine.own.clear();
            for stmt in &self.from.tables.bodies[b] {
                let assigned = machine.step(stmt)?;
                machine.own.push(assigned);
            }
        }
    }

    /// Whether node `node` is where the edge `(b, to)` goes.
    fn is_where(&self, node: usize, (b, to): (usize, usize)) -> bool {
        match self.from.own.get(&(b, to)) {
            Some(leaf) => {
                self.view.cfg.term(node) == Term::Ret
                    && node >= self.view.blocks.len()
                    && self.view.tables.bodies[node].is_empty()
                    && self.view.tables.terms[node].as_ref() == Some(leaf)
            }
            None => self.view.blocks.get(node) == Some(&to),
        }
    }

    /// Every value at which a decision of the dispatch changes, and the widths at
    /// which the decisions read the selector.
    fn turns(&self, selector: Selector<'a>, folded: &[usize]) -> Result<(Vec<u64>, Read), String> {
        // What depends on the selector in which way is the same for all values.
        let mut machine = self.dispatching(selector, 0, Some(RefCell::default()));
        let mut read = Read::NOT;
        for (nth, &b) in [self.root].iter().chain(folded).enumerate() {
            if nth > 0 {
                machine.own.clear();
                // What a folded block assigns no other reads.
                machine.is_past = false;
                for stmt in &self.from.tables.bodies[b] {
                    let Some(assigned) = machine.step(stmt) else {
                        return Err(format!("cannot run folded block {b}"));
                    };
                    machine.own.push(assigned);
                }
            }
            let decision = self.decision(b, &machine);
            let Some(decision) = decision.filter(|part| part.kind != Kind::Other) else {
                return Err(format!("cannot tell what block {b} asks of the selector"));
            };
            if let Some(table) = &self.from.tables.cases[b] {
                machine.turn(decision, table.values.iter().map(|&(v, _)| v as u64));
            }
            read = read.and(decision.read);
        }
        let turns = machine.turns.take().unwrap_or_default();
        Ok((turns.into_inner(), read))
    }

    /// The type of the selector. A variable has none of its own here; the host
    /// declares how wide it is.
    fn selector_type(&self, expr: &PreHirExpr) -> Result<(u32, bool), String> {
        let declared = || match expr {
            PreHirExpr::Var(name) => self.from.widths.get(name).copied(),
            _ => None,
        };
        let bits = || declared().filter(|bits| (1..=64).contains(bits));
        width(&expr_type(expr))
            .or_else(|| bits().map(|bits| (bits, false)))
            .ok_or_else(|| "nothing says how wide the selector is".into())
    }

    /// The table of the block itself, asked for the same: whatever that is, each
    /// value goes where it went.
    fn same_table(&self, from: &CaseTable, table: &CaseTable) -> Result<(), String> {
        let is_same =
            |node: Option<usize>, to| node.is_some_and(|node| self.is_where(node, (self.root, to)));
        let mut left_by = BTreeSet::new();
        for &(value, _) in from.values.iter().chain(&table.values) {
            let Some(to) = looked_up(from, value) else {
                continue;
            };
            if !is_same(looked_up(table, value), to) {
                return Err(format!("value {value} does not go to {to}"));
            }
            left_by.insert((self.root, to));
        }
        if let Some(to) = from.default {
            if !is_same(table.default, to) {
                return Err(format!("the default is not {to}"));
            }
            left_by.insert((self.root, to));
        }
        self.every_way_out_is_taken(&[], &left_by)
    }

    /// Whether every `case` says one value however the selector is extended.
    fn is_plain(table: &CaseTable, ty: (u32, bool), is_typed: bool) -> bool {
        let (bits, _) = ty;
        let mut listed = table.values.iter().map(|&(value, _)| value);
        match bits >= 32 {
            true => listed.all(|value| as_printed(value, ty) == value),
            false if is_typed => true,
            false => listed.all(|value| (0..1 << (bits - 1)).contains(&value)),
        }
    }

    pub(super) fn run(&self) -> Result<(), String> {
        let (view, at) = (self.view, self.at);
        let (Some(HostTerm::Switch(selector, _)), Some(table)) =
            (&view.tables.terms[at], &view.tables.cases[at])
        else {
            return Err("a switch without a selector or a table".into());
        };
        if view.cfg.term(at) != Term::switch(table.targets()) {
            return Err("the table and the graph name different blocks".into());
        }
        let folded = self.folded()?;
        if let Some(b) = folded.iter().find(|&&b| !self.readers.is_droppable(b)) {
            return Err(format!("folded block {b} does more than compare"));
        }
        let root = [self.root];
        let blocks = root.iter().chain(&folded);
        let mut tables = blocks.filter_map(|&b| self.from.tables.cases[b].as_ref());
        if !is_in_order(table) || !tables.all(is_in_order) {
            return Err("a table lists a value twice, or not in order".into());
        }
        if folded.is_empty()
            && let (Some(HostTerm::Switch(own, _)), Some(from)) = (
                &self.from.tables.terms[self.root],
                &self.from.tables.cases[self.root],
            )
            && own == selector
        {
            return self.same_table(from, table);
        }
        let ty = self.selector_type(selector)?;
        let is_typed = width(&expr_type(selector)).is_some();
        if !Self::is_plain(table, ty, is_typed) {
            return Err("a table lists what the selector may not hold as printed".into());
        }
        let extended_by = |extends_sign| Selector {
            expr: selector,
            bits: ty.0,
            extends_sign,
        };
        let (turns, read) = self.turns(extended_by(true), &folded)?;
        if read.least < ty.0 {
            return Err("a folded block reads a part of the selector".into());
        }
        let listed = table.values.iter().map(|&(value, _)| value as u64);
        let ends = [0, 1 << (ty.0 - 1)];
        let kinds = turns.into_iter().chain(listed).chain(ends);
        let around = kinds.flat_map(|v| [v.wrapping_sub(1), v, v.wrapping_add(1)]);
        let probes: BTreeSet<i64> = around.map(|v| as_printed(v as i64, ty)).collect();
        // Nothing says how a value without a type is made wider: either way has
        // to be right.
        let ways: &[bool] = if read.is_widened {
            &[true, false]
        } else {
            &[true]
        };
        let mut left_by = BTreeSet::new();
        for (value, &way) in probes
            .iter()
            .flat_map(|v| ways.iter().map(move |w| (*v, w)))
        {
            let Some(exit) = self.exit_of(extended_by(way), value as u64) else {
                return Err(format!("cannot follow value {value}"));
            };
            let Exit::By(b, to) = exit else {
                continue;
            };
            let node = looked_up(table, value);
            if !node.is_some_and(|node| self.is_where(node, (b, to))) {
                return Err(format!("value {value} goes to {node:?}, not {b} -> {to}"));
            }
            left_by.insert((b, to));
        }
        self.every_way_out_is_taken(&folded, &left_by)
    }

    /// An edge no value takes would vanish from the program.
    fn every_way_out_is_taken(
        &self,
        folded: &[usize],
        left_by: &BTreeSet<(usize, usize)>,
    ) -> Result<(), String> {
        let blocks = [self.root].into_iter().chain(folded.iter().copied());
        let edges = blocks.flat_map(|b| {
            let targets = self.from.cfg.term(b).targets().into_iter();
            targets.map(move |to| (b, to))
        });
        let mut outside = edges.filter(|&edge| !self.is_folded(edge));
        match outside.find(|edge| !left_by.contains(edge)) {
            Some((b, to)) => Err(format!("no value takes {b} -> {to}")),
            None => Ok(()),
        }
    }
}

/// The constant a `case` has for `value`: values repeat beyond the width of the
/// selector.
fn as_printed(value: i64, (bits, signed): (u32, bool)) -> i64 {
    extended(value as u64, (bits, bits >= 32 || signed)) as i64
}

/// Whether the table lists its values ascending and once each.
fn is_in_order(table: &CaseTable) -> bool {
    table.values.is_sorted_by(|(x, _), (y, _)| x < y)
}

/// Where a table that [`is_in_order`] sends `value`.
fn looked_up(table: &CaseTable, value: i64) -> Option<usize> {
    listed(table, value).or(table.default)
}

fn listed(table: &CaseTable, value: i64) -> Option<usize> {
    let at = table.values.binary_search_by_key(&value, |&(v, _)| v);
    at.ok().map(|at| table.values[at].1)
}

/// The same for the `bits`-wide `value` of an original table, which may write
/// it signed or not. `None` when it lists the other way of writing and the
/// `default` is another block: which one is meant is not known.
fn sent_by(table: &CaseTable, value: u64, bits: u32) -> Option<Option<usize>> {
    let as_is = listed(table, value as i64);
    if as_is.is_some() || !(32..64).contains(&bits) {
        return Some(as_is.or(table.default));
    }
    let written = [true, false].map(|signed| extended(value, (bits, signed)) as i64);
    let other = written.into_iter().find_map(|v| listed(table, v));
    match (other, table.default) {
        (Some(to), Some(default)) if to != default => None,
        (to, default) => Some(to.or(default)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn below(rng: &mut u64, n: usize) -> usize {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        (*rng >> 20) as usize % n
    }

    /// Any expression over `selector`, of the shapes the check knows and not.
    fn random(rng: &mut u64, selector: &PreHirExpr, depth: usize) -> PreHirExpr {
        let bits = [8, 8, 8, 16, 64][below(rng, 5)];
        let ty = int(bits, below(rng, 2) == 0);
        if depth == 0 || below(rng, 6) == 0 {
            let value = [0, 1, 3, 100, 127, 128, 255, 256, 300, -1, -3][below(rng, 11)];
            return match below(rng, 5) {
                0..3 => selector.clone(),
                _ => PreHirExpr::Const(extended(value as u64, width(&ty).unwrap()) as i64, ty),
            };
        }
        let mut inner = || Box::new(random(rng, selector, depth - 1));
        let (lhs, rhs) = (inner(), inner());
        let tests = [
            Op::Eq,
            Op::Ne,
            Op::Lt,
            Op::Le,
            Op::Gt,
            Op::Ge,
            Op::SLt,
            Op::SLe,
            Op::SGt,
            Op::SGe,
            Op::LogicalAnd,
            Op::LogicalOr,
        ];
        let (op, ty) = match below(rng, 12) {
            0 => return PreHirExpr::Cast { ty, expr: lhs },
            1 => {
                return PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: lhs,
                    ty: NirType::Bool,
                };
            }
            2..4 => (Op::Add, ty),
            4..6 => (Op::Sub, ty),
            6 => ([Op::And, Op::Or][below(rng, 2)], ty),
            _ => (tests[below(rng, tests.len())], NirType::Bool),
        };
        PreHirExpr::Binary { op, lhs, rhs, ty }
    }

    /// `value` as the type holds it.
    fn held(value: i128, (bits, signed): (u32, bool)) -> i128 {
        let low = value.rem_euclid(1 << bits);
        match signed && low >= 1 << (bits - 1) {
            true => low - (1 << bits),
            false => low,
        }
    }

    /// What C computes for `expr` when `x` is a variable of type `declared`:
    /// the value and its type. It shares nothing with the check.
    fn reference(expr: &PreHirExpr, x: i128, declared: (u32, bool)) -> (i128, (u32, bool)) {
        let of = |ty: &NirType| match ty {
            NirType::Int { bits, signed } => (*bits, *signed),
            _ => (1, false),
        };
        let truth = |is: bool| (i128::from(is), (1, false));
        let eval = |expr| reference(expr, x, declared);
        match expr {
            PreHirExpr::Var(_) => (held(x, declared), declared),
            PreHirExpr::Const(value, ty) => (held(i128::from(*value), of(ty)), of(ty)),
            PreHirExpr::Cast { ty, expr } => (held(eval(expr).0, of(ty)), of(ty)),
            PreHirExpr::Unary { expr, .. } => truth(eval(expr).0 == 0),
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                let ((a, wide), (b, other)) = (eval(lhs), eval(rhs));
                let [(ua, ub), (sa, sb)] = [false, true].map(|signed| {
                    let ty = (wide.0.max(other.0), signed);
                    (held(a, ty), held(b, ty))
                });
                let number = |value| (held(value, of(ty)), of(ty));
                match op {
                    Op::Add => number(a + b),
                    Op::Sub => number(a - b),
                    Op::And => number(a & b),
                    Op::Or => number(a | b),
                    Op::LogicalAnd => truth(a != 0 && b != 0),
                    Op::LogicalOr => truth(a != 0 || b != 0),
                    Op::Eq => truth(ua == ub),
                    Op::Ne => truth(ua != ub),
                    Op::Lt => truth(ua < ub),
                    Op::Le => truth(ua <= ub),
                    Op::Gt => truth(ua > ub),
                    Op::Ge => truth(ua >= ub),
                    Op::SLt => truth(sa < sb),
                    Op::SLe => truth(sa <= sb),
                    Op::SGt => truth(sa > sb),
                    Op::SGe => truth(sa >= sb),
                    _ => unreachable!("not made here"),
                }
            }
            _ => unreachable!("not made here"),
        }
    }

    /// What the check evaluates is what C computes when `x` has 8 bits, signed
    /// or not, as an answer and as what a table is asked for. What reads fewer
    /// bits of it is refused.
    #[test]
    fn a_value_is_what_a_variable_of_that_width_gives() {
        let x = PreHirExpr::Var("x".into());
        let widths = Widths::from([("x".to_string(), 8)]);
        let (mut rng, mut answers, mut asked) = (0x2545_f491_4f6c_dd1d, 0, 0);
        for round in 0..100_000 {
            let expr = random(&mut rng, &x, 4);
            let signed = round % 2 == 0;
            for v in [0, 3, 56, 60, 127, 128, 200, 253, 255] {
                let machine = Machine {
                    widths: &widths,
                    selector: &x,
                    value: v,
                    bits: 8,
                    extends_sign: signed,
                    turns: None,
                    is_past: false,
                    known: HashMap::new(),
                    own: Vec::new(),
                };
                let (is, _) = reference(&expr, i128::from(v), (8, signed));
                let is_accepted = |part: &Part| part.read.least >= 8;
                if let Some(part) = machine.holds(&expr).filter(is_accepted) {
                    assert_eq!(part.value != 0, is != 0, "{v}, {signed}: {expr:?}");
                    answers += 1;
                }
                let index = machine.index(&expr).filter(is_accepted);
                if let (Some(part), true) = (index, expr != x) {
                    assert_eq!(part.value, is as u64, "{v}, {signed}: {expr:?}");
                    asked += 1;
                }
            }
        }
        assert!(answers > 50_000 && asked > 50_000, "{answers} {asked}");
    }

    /// Every answer about an 8-bit selector is the answer about the last value
    /// tried before it, for all 256 values.
    #[test]
    fn no_answer_changes_between_two_values_that_are_tried() {
        let x = PreHirExpr::Var("x".into());
        let typed = |signed| PreHirExpr::Cast {
            ty: int(8, signed),
            expr: Box::new(x.clone()),
        };
        let widths = Widths::from([("x".to_string(), 8)]);
        let (mut rng, mut known, mut changing) = (0x9e37_79b9_7f4a_7c15, 0, 0);
        for round in 0..200_000 {
            let selector = [&x, &typed(false), &typed(true)][round % 3].clone();
            let ty = width(&expr_type(&selector)).unwrap_or((8, false));
            let cond = random(&mut rng, &selector, 4);
            let at = |value: i64, turns| Machine {
                widths: &widths,
                selector: &selector,
                value: value as u64,
                bits: 8,
                extends_sign: round % 2 == 0,
                turns,
                is_past: false,
                known: HashMap::new(),
                own: Vec::new(),
            };
            let first = at(0, Some(RefCell::default()));
            let Some(part) = first.holds(&cond) else {
                continue;
            };
            if part.kind == Kind::Other || part.read.least < 8 {
                continue;
            }
            let turns = first.turns.unwrap().into_inner();
            let tried: BTreeSet<u8> = turns
                .into_iter()
                .chain([0, 128])
                .flat_map(|v| [v.wrapping_sub(1), v, v.wrapping_add(1)])
                .map(|v| v as u8)
                .collect();
            let answer = |v: u8| {
                let printed = as_printed(i64::from(v), ty);
                at(printed, None).holds(&cond).map(|part| part.value)
            };
            let mut last = None;
            let mut answers = BTreeSet::new();
            for v in 0..=255 {
                let is = answer(v);
                if tried.contains(&v) {
                    last = is;
                }
                assert!(is.is_some() && is == last, "{v}: {cond:?}");
                answers.insert(is);
            }
            known += 1;
            changing += usize::from(answers.len() == 2);
        }
        assert!(known > 10_000 && changing > 5_000, "{known} {changing}");
    }
}
