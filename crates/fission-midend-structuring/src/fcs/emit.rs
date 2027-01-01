//! Materialization: a certificate becomes statements (RFC §7).
//!
//! Generic over the opaque host-lowered pieces so the planner and checker can
//! be tested without a host: `B` is a block body, `T` a lowered terminator
//! (the snapshot condition of a `Cond`, the selector of a `Switch`, the value of
//! a `Ret`). FCS adds only labels, jumps, `If`, `Switch`, `Loop` and `Return`
//! around them and never re-lowers either.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use super::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use super::cfg::{Cfg, Term};

/// Which block a `switch` goes to for each value of its selector: the listed
/// value's, else `default`. Without a `default` the selector is known to have
/// one of the listed values. Taken from the host, never recomputed here.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CaseTable {
    /// Each value once, ascending, none of them leading to `default`.
    pub values: Vec<(i64, usize)>,
    pub default: Option<usize>,
}

impl CaseTable {
    pub fn new(mut values: Vec<(i64, usize)>, default: Option<usize>) -> CaseTable {
        values.retain(|&(_, block)| Some(block) != default);
        values.sort_unstable();
        CaseTable { values, default }
    }

    /// The distinct blocks it leads to, ascending.
    pub fn targets(&self) -> Vec<usize> {
        let listed = self.values.iter().map(|&(_, block)| block);
        let mut targets: Vec<usize> = listed.chain(self.default).collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }
}

/// The body table of decision Q4: the host-lowered `(body, terminator)` per
/// block index, captured once before materialization. `terms[b]` is `Some`
/// for `Cond` (the condition), `Switch` (the selector) and `Ret` (the return)
/// blocks, `cases[b]` for `Switch` blocks.
#[derive(Clone, Debug)]
pub struct Tables<B, T> {
    pub bodies: Vec<B>,
    pub terms: Vec<Option<T>>,
    pub cases: Vec<Option<CaseTable>>,
    /// Whether the body of each block prints nothing. Only then may a `while`
    /// ask the block's condition and leave the body out.
    pub empty: Vec<bool>,
    /// Whether an edge to this block may be emitted as `Exit::Leave` /
    /// `After::Leave` (empty body, `Term::Ret`, no side-effecting call).
    pub can_leave: Vec<bool>,
}

/// The test of a loop. Its condition says to go on, unless it is `negated`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopTest<T> {
    /// `while (1) { .. }`
    Forever,
    /// `while (c) { .. }`
    While { cond: T, negated: bool },
    /// `do { .. } while (c);`
    DoWhile { cond: T, negated: bool },
}

/// An emitted statement. Labels are named after the block they precede.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt<B, T> {
    Label(usize),
    Body(B),
    If {
        cond: T,
        negated: bool,
        then_: Vec<Stmt<B, T>>,
        else_: Vec<Stmt<B, T>>,
    },
    /// Control never runs from one case into the next: a case that reaches its
    /// end goes on after the `switch`.
    Switch {
        selector: T,
        cases: Vec<Case<B, T>>,
    },
    Loop {
        test: LoopTest<T>,
        body: Vec<Stmt<B, T>>,
    },
    Goto(usize),
    /// Both belong to the innermost `Loop`. No `Break` stands inside a `Switch`
    /// of that loop, where C would take it for the `switch`'s own.
    Break,
    Continue,
    Return(T),
}

/// `case v: case w: default: { body }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case<B, T> {
    pub values: Vec<i64>,
    pub is_default: bool,
    pub body: Vec<Stmt<B, T>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmitError {
    /// The certificate names an edge the CFG does not have.
    BadEdge(Edge),
    /// A block's terminator does not fit its role in the certificate.
    BadBlock(usize),
    /// The table has no terminator for a `Cond` or `Ret` block.
    MissingTerm(usize),
    /// A loop has a form its body does not fit. Carries the loop's first block.
    BadForm(usize),
    /// A sequence of no regions, which starts at no block.
    EmptySequence,
    /// A sequence of one region, which is a second way to write that region.
    SequenceOfOne,
    /// A loop goes on at a block the CFG does not have.
    MissingBlock(usize),
}

fn note_target(cfg: &Cfg, e: Edge, out: &mut BTreeSet<usize>) -> Result<(), EmitError> {
    out.insert(cfg.edge_target(e).ok_or(EmitError::BadEdge(e))?);
    Ok(())
}

/// In arm order: a nested arm's own targets come before the next arm.
fn arm_targets<'a>(
    cfg: &Cfg,
    arms: impl IntoIterator<Item = &'a Arm>,
    out: &mut BTreeSet<usize>,
) -> Result<(), EmitError> {
    for arm in arms {
        if let Some(e) = arm.goto_edge() {
            note_target(cfg, e, out)?;
        }
        if let Some(nested) = arm.nested() {
            goto_targets(cfg, nested, out)?;
        }
    }
    Ok(())
}

fn goto_targets(cfg: &Cfg, r: &Region, out: &mut BTreeSet<usize>) -> Result<(), EmitError> {
    match r {
        Region::Basic {
            exit: Exit::Goto(e),
            ..
        } => note_target(cfg, *e, out),
        Region::Basic { .. } | Region::Return(_) => Ok(()),
        Region::Conditional { t, f, .. } => arm_targets(cfg, [t, f], out),
        Region::Switch { arms, .. } => arm_targets(cfg, arms, out),
        // Materialization relies on this: it asks a loop for its first block.
        Region::Sequence(items) if items.is_empty() => Err(EmitError::EmptySequence),
        Region::Sequence(items) if items.len() == 1 => Err(EmitError::SequenceOfOne),
        Region::Sequence(items) => {
            let mut items = items.iter();
            items.try_for_each(|item| goto_targets(cfg, item, out))
        }
        Region::Loop { body, after, .. } => {
            if let After::Goto(to) = after {
                if *to >= cfg.n() {
                    return Err(EmitError::MissingBlock(*to));
                }
                out.insert(*to);
            }
            goto_targets(cfg, body, out)
        }
    }
}

/// Turn a certificate, one region per entry of `cfg`, into one statement list:
/// the regions stand one after another. An entry after the first has a label
/// even if no `goto` targets it, since the function is entered there.
///
/// Polarity is derived: a `Transfer(Fallthrough)` arm is the omitted one (the
/// test is negated when the omitted arm is the true arm); otherwise the original
/// order is kept.
pub fn materialize<B: Clone, T: Clone>(
    cfg: &Cfg,
    cert: &[Rc<Region>],
    tables: &Tables<B, T>,
) -> Result<Vec<Stmt<B, T>>, EmitError> {
    let mut labels: BTreeSet<usize> = cfg.entries().iter().skip(1).copied().collect();
    for region in cert {
        goto_targets(cfg, region, &mut labels)?;
    }
    let mut out = Vec::new();
    let emitter = Emitter {
        cfg,
        labels: &labels,
        tables,
    };
    for region in cert {
        emitter.region(region, &mut out)?;
    }
    Ok(out)
}

fn head<B: Clone, T: Clone>(
    b: usize,
    labels: &BTreeSet<usize>,
    tables: &Tables<B, T>,
    out: &mut Vec<Stmt<B, T>>,
) {
    if labels.contains(&b) {
        out.push(Stmt::Label(b));
    }
    out.push(Stmt::Body(tables.bodies[b].clone()));
}

/// The condition to stay in the loop, and whether it is negated, if `stmt` does
/// nothing but leave the loop or go on: `if (c) break;`.
fn stays_if<B, T: Clone>(stmt: &Stmt<B, T>) -> Option<(T, bool)> {
    match stmt {
        Stmt::If {
            cond,
            negated,
            then_,
            else_,
        } if matches!(then_.as_slice(), [Stmt::Break]) && else_.is_empty() => {
            Some((cond.clone(), !negated))
        }
        _ => None,
    }
}

/// What materialization reads while it walks the certificate.
struct Emitter<'a, B, T> {
    cfg: &'a Cfg,
    labels: &'a BTreeSet<usize>,
    tables: &'a Tables<B, T>,
}

impl<B: Clone, T: Clone> Emitter<'_, B, T> {
    /// The label (if some `goto` targets `b`) and the body of block `b`.
    fn head(&self, b: usize, out: &mut Vec<Stmt<B, T>>) {
        head(b, self.labels, self.tables, out);
    }

    fn term_of(&self, b: usize) -> Result<T, EmitError> {
        self.tables.terms[b]
            .clone()
            .ok_or(EmitError::MissingTerm(b))
    }

    fn leave_target(&self, to: usize) -> Result<T, EmitError> {
        if to >= self.cfg.n() {
            return Err(EmitError::MissingBlock(to));
        }
        if self.cfg.term(to) != Term::Ret || !self.tables.empty[to] || !self.tables.can_leave[to] {
            return Err(EmitError::BadBlock(to));
        }
        self.term_of(to)
    }

    /// The statement an exit takes, if it takes one.
    fn exit(&self, exit: &Exit) -> Result<Option<Stmt<B, T>>, EmitError> {
        Ok(match exit {
            Exit::Fallthrough(_) => None,
            Exit::Goto(e) => {
                let target = self.cfg.edge_target(*e).ok_or(EmitError::BadEdge(*e))?;
                Some(Stmt::Goto(target))
            }
            Exit::Break(_) => Some(Stmt::Break),
            Exit::Continue(_) => Some(Stmt::Continue),
            Exit::Leave(e) => {
                let target = self.cfg.edge_target(*e).ok_or(EmitError::BadEdge(*e))?;
                Some(Stmt::Return(self.leave_target(target)?))
            }
        })
    }

    /// `body` repeated, its label in front: jumping there starts a round, from
    /// inside the loop as from outside. A test at its start or end moves into the
    /// loop's head or foot.
    fn repeated(
        &self,
        form: LoopForm,
        (body, after): (&Region, After),
        out: &mut Vec<Stmt<B, T>>,
    ) -> Result<(), EmitError> {
        let head = body.entry();
        let misfit = EmitError::BadForm(head);
        let mut inside = Vec::new();
        self.region(body, &mut inside)?;
        if let Some(Stmt::Label(_)) = inside.first() {
            out.push(inside.remove(0));
        }
        let test = match form {
            LoopForm::Forever => LoopTest::Forever,
            LoopForm::While => {
                // The test stands behind the body of its block.
                let test = inside.get(1).and_then(stays_if);
                let prints_only_the_test = |_: &_| self.tables.empty[head];
                let (cond, negated) = test.filter(prints_only_the_test).ok_or(misfit)?;
                inside.drain(..2);
                LoopTest::While { cond, negated }
            }
            LoopForm::DoWhile => {
                let (cond, negated) = inside.last().and_then(stays_if).ok_or(misfit)?;
                inside.pop();
                LoopTest::DoWhile { cond, negated }
            }
        };
        out.push(Stmt::Loop { test, body: inside });
        out.extend(match after {
            After::Flow => None,
            After::Goto(to) => Some(Stmt::Goto(to)),
            After::Break => Some(Stmt::Break),
            After::Continue => Some(Stmt::Continue),
            After::Leave(to) => Some(Stmt::Return(self.leave_target(to)?)),
        });
        Ok(())
    }

    fn basic(&self, block: usize, exit: &Exit, out: &mut Vec<Stmt<B, T>>) -> Result<(), EmitError> {
        if !matches!(self.cfg.term(block), Term::Br(_)) {
            return Err(EmitError::BadBlock(block));
        }
        self.head(block, out);
        out.extend(self.exit(exit)?);
        Ok(())
    }

    fn ret(&self, b: usize, out: &mut Vec<Stmt<B, T>>) -> Result<(), EmitError> {
        if !matches!(self.cfg.term(b), Term::Ret) {
            return Err(EmitError::BadBlock(b));
        }
        self.head(b, out);
        out.push(Stmt::Return(self.term_of(b)?));
        Ok(())
    }

    /// The statements of one non-omitted arm.
    fn arm(&self, a: &Arm) -> Result<Vec<Stmt<B, T>>, EmitError> {
        let mut v = Vec::new();
        match a {
            Arm::Nested(r) => self.region(r, &mut v)?,
            Arm::Transfer(exit) => v.extend(self.exit(exit)?),
        }
        Ok(v)
    }

    fn conditional(
        &self,
        block: usize,
        (t, f): (&Arm, &Arm),
        out: &mut Vec<Stmt<B, T>>,
    ) -> Result<(), EmitError> {
        if !matches!(self.cfg.term(block), Term::Cond(..)) {
            return Err(EmitError::BadBlock(block));
        }
        self.head(block, out);
        let cond = self.term_of(block)?;
        let omitted = |a: &Arm| matches!(a, Arm::Transfer(Exit::Fallthrough(_)));
        // The omitted arm is the one the test falls past; the test is negated
        // when that is the true arm.
        let (negated, then_arm, else_arm) = match (omitted(t), omitted(f)) {
            (true, false) => (true, f, None),
            (false, true) => (false, t, None),
            (false, false) => (false, t, Some(f)),
            (true, true) => return Err(EmitError::BadBlock(block)),
        };
        out.push(Stmt::If {
            cond,
            negated,
            then_: self.arm(then_arm)?,
            else_: match else_arm {
                Some(a) => self.arm(a)?,
                None => Vec::new(),
            },
        });
        Ok(())
    }

    /// One `case` per target, those with the smallest value first and the
    /// `default` last.
    fn switch(
        &self,
        block: usize,
        arms: &[Arm],
        out: &mut Vec<Stmt<B, T>>,
    ) -> Result<(), EmitError> {
        let (targets, table) = match (self.cfg.term(block), &self.tables.cases[block]) {
            (Term::Switch(to), Some(table)) if *to == *table.targets() => (to, table),
            _ => return Err(EmitError::BadBlock(block)),
        };
        if targets.len() != arms.len() {
            return Err(EmitError::BadBlock(block));
        }
        self.head(block, out);
        let mut listed: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
        for &(value, to) in &table.values {
            listed.entry(to).or_default().push(value);
        }
        let mut cases = Vec::with_capacity(arms.len());
        for (arm, &target) in arms.iter().zip(targets.iter()) {
            cases.push(Case {
                values: listed.remove(&target).unwrap_or_default(),
                is_default: table.default == Some(target),
                body: self.arm(arm)?,
            });
        }
        cases.sort_by_key(|case| (case.is_default, case.values.first().copied()));
        out.push(Stmt::Switch {
            selector: self.term_of(block)?,
            cases,
        });
        Ok(())
    }

    fn region(&self, r: &Region, out: &mut Vec<Stmt<B, T>>) -> Result<(), EmitError> {
        match r {
            Region::Basic { block, exit } => self.basic(*block, exit, out),
            Region::Return(b) => self.ret(*b, out),
            Region::Conditional { block, t, f } => self.conditional(*block, (t, f), out),
            Region::Switch { block, arms } => self.switch(*block, arms, out),
            Region::Sequence(items) => {
                let mut items = items.iter();
                items.try_for_each(|item| self.region(item, out))
            }
            Region::Loop { form, body, after } => self.repeated(*form, (body, *after), out),
        }
    }
}
