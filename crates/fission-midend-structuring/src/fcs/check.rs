//! The local checker (RFC §7). Shares no code with the planner, the rules or
//! the materializer: it re-derives a block-tagged program from the
//! certificate and the body table, requires the emitted statements to equal
//! it, and rebuilds the CFG from the tagged program's textual flow.
//!
//! Provenance is the certificate's block index (decision Q4). The checker
//! never recovers a block from an emitted statement, so two blocks with
//! identical bodies cannot alias.
//!
//! A loop is checked by what `while (1)` does and nothing else: its end leads to
//! its first block, `continue` leads there too, and `break` leads to what comes
//! behind the loop. Each of those must be the block the function's own edge goes
//! to.
//!
//! `while (c)` and `do .. while (c)` are that loop with `if (!c) break;` first or
//! last, and are followed as such. A `while` prints nothing else of the block it
//! asks, so that block's body must be empty. A `continue` of a `do` goes to the
//! test and not to the first block, so it realizes no edge.
//!
//! It proves that the output realizes exactly the CFG's edges over unchanged
//! bodies. It does not prove that lowering was right (that is `verify`'s job).
//!
//! A certificate has one region per entry of the CFG. Their statements stand in
//! one list, so a label at the top level of one is visible from all, but each
//! region's flow is followed by itself: control never runs from the end of one
//! into the next.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use super::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use super::cfg::{Cfg, Term};
use super::emit::{Case, CaseTable, LoopTest, Stmt, Tables};

/// The clause of RFC §7 that rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clause {
    Own,
    Edge,
    Pol,
    /// The case values of a `switch` do not lead where the host's table says.
    Case,
    Eval,
    Scope,
    Cont,
    Prov,
    /// The certificate does not even name a well-formed program.
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckError {
    pub clause: Clause,
    pub detail: String,
}

pub(super) fn err<X>(clause: Clause, detail: impl Into<String>) -> Result<X, CheckError> {
    Err(CheckError {
        clause,
        detail: detail.into(),
    })
}

// ---- the block-tagged program -------------------------------------------

struct Item {
    b: usize,
    label: bool,
    term: Tail,
}

enum Tail {
    Fall,
    Goto(usize),
    /// The two that belong to the innermost loop.
    Break,
    Continue,
    Leave(usize),
    Ret,
    If {
        negated: bool,
        then_: Vec<Item>,
        else_: Vec<Item>,
    },
    /// The arm of each distinct target, in slot order.
    Switch(Vec<(usize, Vec<Item>)>),
    /// The item is no block of its own; its label is its first block's. The block
    /// that a form asks is the first or last of `body`, with its test.
    Loop {
        form: LoopForm,
        body: Vec<Item>,
    },
}

/// The pseudo block index of a statement that only jumps.
const JUMP_ITEM: usize = usize::MAX;

impl Item {
    fn jump(term: Tail) -> Item {
        Item {
            b: JUMP_ITEM,
            label: false,
            term,
        }
    }

    /// Whether a block stands here.
    fn is_block(&self) -> bool {
        self.b != JUMP_ITEM && !matches!(self.term, Tail::Loop { .. })
    }

    /// Whether a block stands here that does no more after its body than leave
    /// the loop or go on.
    fn tests_the_loop(&self) -> bool {
        let Tail::If { then_, else_, .. } = &self.term else {
            return false;
        };
        let leaves = |arm: &Item| arm.b == JUMP_ITEM && matches!(arm.term, Tail::Break);
        matches!(then_.as_slice(), [arm] if leaves(arm)) && else_.is_empty()
    }
}

fn note_target(cfg: &Cfg, e: Edge, set: &mut [bool]) -> Result<(), CheckError> {
    match cfg.edge_target(e) {
        Some(t) => {
            set[t] = true;
            Ok(())
        }
        None => err(Clause::Malformed, format!("edge {e:?} is not in the CFG")),
    }
}

fn scan_arms<'a>(
    cfg: &Cfg,
    arms: impl IntoIterator<Item = &'a Arm>,
    set: &mut [bool],
) -> Result<(), CheckError> {
    arms.into_iter().try_for_each(|arm| match arm {
        Arm::Transfer(Exit::Goto(e)) => note_target(cfg, *e, set),
        Arm::Transfer(_) => Ok(()),
        Arm::Nested(nested) => scan_targets(cfg, nested, set),
    })
}

/// Every block that some `goto` targets, so those blocks get a label.
fn scan_targets(cfg: &Cfg, r: &Region, set: &mut [bool]) -> Result<(), CheckError> {
    match r {
        Region::Basic {
            exit: Exit::Goto(e),
            ..
        } => note_target(cfg, *e, set),
        Region::Basic { .. } | Region::Return(_) => Ok(()),
        Region::Conditional { t, f, .. } => scan_arms(cfg, [t, f], set),
        Region::Switch { arms, .. } => scan_arms(cfg, arms, set),
        // Expansion relies on this: a sequence of none starts at no block.
        Region::Sequence(items) if items.len() < 2 => {
            err(Clause::Malformed, "a sequence of fewer than two regions")
        }
        Region::Sequence(items) => {
            let mut items = items.iter();
            items.try_for_each(|item| scan_targets(cfg, item, set))
        }
        Region::Loop { body, after, .. } => {
            if let After::Goto(to) = after {
                if *to >= cfg.n() {
                    return err(Clause::Malformed, format!("no block {to} behind a loop"));
                }
                set[*to] = true;
            }
            scan_targets(cfg, body, set)
        }
    }
}

fn expand_return(cfg: &Cfg, b: usize, label: bool) -> Result<Vec<Item>, CheckError> {
    let Term::Ret = cfg.term(b) else {
        return err(Clause::Malformed, format!("block {b} is not a Ret"));
    };
    Ok(vec![Item {
        b,
        label,
        term: Tail::Ret,
    }])
}

/// What expansion reads while it walks the certificate.
struct Expander<'a> {
    cfg: &'a Cfg,
    /// The blocks whose labels are not placed yet. The outermost thing that
    /// starts at a block has its label.
    targeted: Vec<Cell<bool>>,
    /// The blocks whose bodies print nothing.
    empty: &'a [bool],
    /// The empty pure `Ret` blocks that `Leave` may copy.
    can_leave: &'a [bool],
}

impl Expander<'_> {
    fn check_leave_target(&self, to: usize) -> Result<usize, CheckError> {
        if to >= self.cfg.n() || self.cfg.term(to) != Term::Ret {
            return err(Clause::Edge, format!("leave target {to} is not a Ret"));
        }
        if !self.empty[to] {
            return err(
                Clause::Own,
                format!("leaving to non-empty block {to} would lose its statements"),
            );
        }
        if !self.can_leave[to] {
            return err(
                Clause::Own,
                format!("return of block {to} may not be copied"),
            );
        }
        Ok(to)
    }

    fn expand_basic(
        &self,
        block: usize,
        exit: &Exit,
        label: bool,
    ) -> Result<Vec<Item>, CheckError> {
        let Term::Br(_) = self.cfg.term(block) else {
            return err(Clause::Malformed, format!("block {block} is not a Br"));
        };
        let e0 = Edge {
            src: block,
            slot: 0,
        };
        let term = match exit {
            Exit::Fallthrough(e) if *e == e0 => Tail::Fall,
            Exit::Goto(e) if *e == e0 => Tail::Goto(self.cfg.edge_target(*e).unwrap()),
            Exit::Break(e) if *e == e0 => Tail::Break,
            Exit::Continue(e) if *e == e0 => Tail::Continue,
            Exit::Leave(e) if *e == e0 => {
                let to = self.cfg.edge_target(*e).unwrap();
                Tail::Leave(self.check_leave_target(to)?)
            }
            _ => {
                return err(
                    Clause::Edge,
                    format!("exit of block {block} names {exit:?}"),
                );
            }
        };
        Ok(vec![Item {
            b: block,
            label,
            term,
        }])
    }

    /// One arm: `None` is the omitted (fallthrough) arm.
    fn arm(&self, block: usize, a: &Arm, slot: u32) -> Result<Option<Vec<Item>>, CheckError> {
        let edge = Edge { src: block, slot };
        let want = self.cfg.edge_target(edge).unwrap();
        match a {
            Arm::Nested(n) if n.entry() != want => err(
                Clause::Pol,
                format!(
                    "arm for slot {slot} of block {block} starts at {} not {want}",
                    n.entry()
                ),
            ),
            Arm::Nested(n) => Ok(Some(self.region(n)?)),
            Arm::Transfer(Exit::Fallthrough(e)) if *e != edge => err(
                Clause::Pol,
                format!("fallthrough names {e:?}, arm is {edge:?}"),
            ),
            Arm::Transfer(Exit::Fallthrough(_)) => Ok(None),
            Arm::Transfer(Exit::Goto(e) | Exit::Break(e) | Exit::Continue(e) | Exit::Leave(e))
                if *e != edge =>
            {
                err(Clause::Pol, format!("jump names {e:?}, arm is {edge:?}"))
            }
            // The jump becomes a one-statement list: a pseudo item.
            Arm::Transfer(Exit::Goto(_)) => Ok(Some(vec![Item::jump(Tail::Goto(want))])),
            Arm::Transfer(Exit::Break(_)) => Ok(Some(vec![Item::jump(Tail::Break)])),
            Arm::Transfer(Exit::Continue(_)) => Ok(Some(vec![Item::jump(Tail::Continue)])),
            Arm::Transfer(Exit::Leave(_)) => Ok(Some(vec![Item::jump(Tail::Leave(
                self.check_leave_target(want)?,
            ))])),
        }
    }

    /// Whether `b` has a label, which then stands here and nowhere further in.
    fn take_label(&self, b: usize) -> bool {
        self.targeted[b].take()
    }

    fn repeated(
        &self,
        form: LoopForm,
        (body, after): (&Region, After),
    ) -> Result<Vec<Item>, CheckError> {
        let head = body.entry();
        let label = self.take_label(head);
        let body = self.region(body)?;
        let asked = match form {
            LoopForm::Forever => None,
            LoopForm::While => Some(body.first()),
            LoopForm::DoWhile => Some(body.last()),
        };
        if asked.is_some_and(|item| !item.is_some_and(Item::tests_the_loop)) {
            return err(
                Clause::Malformed,
                format!("the loop at block {head} has no {form:?} test"),
            );
        }
        if form == LoopForm::While && !self.empty[head] {
            return err(
                Clause::Own,
                format!("a while would lose the statements of block {head}"),
            );
        }
        let mut items = vec![Item {
            b: head,
            label,
            term: Tail::Loop { form, body },
        }];
        items.extend(match after {
            After::Flow => None,
            After::Goto(to) => Some(Item::jump(Tail::Goto(to))),
            After::Break => Some(Item::jump(Tail::Break)),
            After::Continue => Some(Item::jump(Tail::Continue)),
            After::Leave(to) => Some(Item::jump(Tail::Leave(self.check_leave_target(to)?))),
        });
        Ok(items)
    }

    fn cond(
        &self,
        block: usize,
        (t, f): (&Arm, &Arm),
        label: bool,
    ) -> Result<Vec<Item>, CheckError> {
        let Term::Cond(..) = self.cfg.term(block) else {
            return err(Clause::Malformed, format!("block {block} is not a Cond"));
        };
        let at = self.arm(block, t, 0)?;
        let af = self.arm(block, f, 1)?;
        let (negated, then_, else_) = match (at, af) {
            (None, Some(x)) => (true, x, Vec::new()),
            (Some(x), None) => (false, x, Vec::new()),
            (Some(x), Some(y)) => (false, x, y),
            (None, None) => return err(Clause::Malformed, "both arms omitted"),
        };
        Ok(vec![Item {
            b: block,
            label,
            term: Tail::If {
                negated,
                then_,
                else_,
            },
        }])
    }

    fn switch(&self, block: usize, arms: &[Arm], label: bool) -> Result<Vec<Item>, CheckError> {
        let Term::Switch(targets) = self.cfg.term(block) else {
            return err(Clause::Malformed, format!("block {block} is not a Switch"));
        };
        if arms.len() != targets.len() {
            return err(
                Clause::Case,
                format!("block {block} has {} arms", arms.len()),
            );
        }
        let mut lists = Vec::with_capacity(arms.len());
        for ((slot, arm), &target) in (0u32..).zip(arms).zip(targets.iter()) {
            lists.push((target, self.arm(block, arm, slot)?.unwrap_or_default()));
        }
        Ok(vec![Item {
            b: block,
            label,
            term: Tail::Switch(lists),
        }])
    }

    fn region(&self, r: &Region) -> Result<Vec<Item>, CheckError> {
        let label = |b: usize| self.take_label(b);
        match r {
            Region::Basic { block, exit } => self.expand_basic(*block, exit, label(*block)),
            Region::Return(b) => expand_return(self.cfg, *b, label(*b)),
            Region::Conditional { block, t, f } => self.cond(*block, (t, f), label(*block)),
            Region::Switch { block, arms } => self.switch(*block, arms, label(*block)),
            Region::Sequence(list) => {
                let mut items = Vec::with_capacity(list.len());
                for part in list {
                    items.extend(self.region(part)?);
                }
                Ok(items)
            }
            Region::Loop { form, body, after } => self.repeated(*form, (body, *after)),
        }
    }
}

// ---- comparison with the emitted statements -----------------------------

/// A position in the emitted statements.
struct Cursor<'a, B, T> {
    got: &'a [Stmt<B, T>],
    pos: usize,
}

impl<'a, B, T> Cursor<'a, B, T> {
    fn new(got: &'a [Stmt<B, T>]) -> Cursor<'a, B, T> {
        Cursor { got, pos: 0 }
    }

    fn expect_end(&self) -> Result<(), CheckError> {
        match self.pos == self.got.len() {
            true => Ok(()),
            false => err(
                Clause::Own,
                "emitted statements continue past the certificate",
            ),
        }
    }

    fn next(&mut self, want: &str) -> Result<&'a Stmt<B, T>, CheckError> {
        let s = self.got.get(self.pos);
        self.pos += 1;
        match s {
            Some(s) => Ok(s),
            None => err(Clause::Own, format!("emitted statements end before {want}")),
        }
    }

    /// The statement of a tail that only jumps.
    fn expect_jump(&mut self, tail: &Tail) -> Result<(), CheckError> {
        match (self.next("a jump")?, tail) {
            (Stmt::Goto(x), Tail::Goto(l)) if x == l => Ok(()),
            (Stmt::Break, Tail::Break) | (Stmt::Continue, Tail::Continue) => Ok(()),
            (_, Tail::Goto(l)) => err(Clause::Edge, format!("expected goto {l}")),
            (_, Tail::Break) => err(Clause::Edge, "expected break"),
            _ => err(Clause::Edge, "expected continue"),
        }
    }

    fn expect_label(&mut self, b: usize) -> Result<(), CheckError> {
        match self.next("a label")? {
            Stmt::Label(x) if *x == b => Ok(()),
            _ => err(Clause::Scope, format!("expected label {b}")),
        }
    }
}

/// A test is the host's condition of block `b`, with the polarity `negated`.
fn compare_test<B, T: PartialEq>(
    b: usize,
    negated: bool,
    tables: &Tables<B, T>,
    (cond, got): (&T, bool),
) -> Result<(), CheckError> {
    if tables.terms[b].as_ref() != Some(cond) {
        return err(
            Clause::Pol,
            format!("test of block {b} is not the host's condition"),
        );
    }
    match got == negated {
        true => Ok(()),
        false => err(Clause::Pol, format!("polarity of block {b}")),
    }
}

fn compare_if<B: PartialEq, T: PartialEq>(
    b: usize,
    (negated, then_, else_): (bool, &[Item], &[Item]),
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    let Stmt::If {
        cond,
        negated: n2,
        then_: t2,
        else_: e2,
    } = cur.next("an if")?
    else {
        return err(
            Clause::Eval,
            format!("block {b} has no test after its body"),
        );
    };
    compare_test(b, negated, tables, (cond, *n2))?;
    compare(then_, tables, t2)?;
    compare(else_, tables, e2)
}

/// The one block that every label of `case` leads to, where `listed` has the
/// block of each value.
fn case_target<B, T>(
    listed: &BTreeMap<i64, usize>,
    default: Option<usize>,
    case: &Case<B, T>,
) -> Option<usize> {
    let values = case.values.iter().map(|value| listed.get(value).copied());
    let mut leads_to = values.chain(case.is_default.then_some(default));
    let first = leads_to.next()?;
    leads_to.all(|to| to == first).then_some(first)?
}

/// The case that leads to each block; `None` if more than one does.
fn cases_by_target<'a, B, T>(
    table: &CaseTable,
    cases: &'a [Case<B, T>],
) -> BTreeMap<usize, Option<&'a Case<B, T>>> {
    let mut listed = BTreeMap::new();
    for &(value, block) in &table.values {
        listed.entry(value).or_insert(block);
    }
    let mut own = BTreeMap::new();
    for case in cases {
        if let Some(target) = case_target(&listed, table.default, case) {
            let only = own.entry(target).and_modify(|only| *only = None);
            only.or_insert(Some(case));
        }
    }
    own
}

/// C-case: the emitted values and `default` are the table's, each once.
fn same_labels<B, T>(table: &CaseTable, cases: &[Case<B, T>]) -> bool {
    let mut emitted: Vec<i64> = cases.iter().flat_map(|c| c.values.clone()).collect();
    emitted.sort_unstable();
    let defaults = cases.iter().filter(|c| c.is_default).count();
    emitted
        .iter()
        .eq(table.values.iter().map(|(value, _)| value))
        && defaults == usize::from(table.default.is_some())
}

fn compare_switch<B: PartialEq, T: PartialEq>(
    b: usize,
    arms: &[(usize, Vec<Item>)],
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    let Stmt::Switch { selector, cases } = cur.next("a switch")? else {
        return err(
            Clause::Eval,
            format!("block {b} has no switch after its body"),
        );
    };
    if tables.terms[b].as_ref() != Some(selector) {
        return err(
            Clause::Eval,
            format!("selector of block {b} is not the host's"),
        );
    }
    let table = match &tables.cases[b] {
        Some(table) if same_labels(table, cases) && cases.len() == arms.len() => table,
        _ => return err(Clause::Case, format!("case labels of block {b}")),
    };
    let own = cases_by_target(table, cases);
    for (target, items) in arms {
        match own.get(target) {
            Some(Some(case)) => compare(items, tables, &case.body)?,
            _ => return err(Clause::Case, format!("cases of block {b} for {target}")),
        }
    }
    Ok(())
}

/// The optional label and the body of one block.
fn compare_head<B: PartialEq, T: PartialEq>(
    item: &Item,
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    if item.label {
        cur.expect_label(item.b)?;
    }
    match cur.next("a body")? {
        Stmt::Body(x) if *x == tables.bodies[item.b] => Ok(()),
        _ => err(
            Clause::Own,
            format!("body of block {} differs or is misplaced", item.b),
        ),
    }
}

fn compare_return<B, T: PartialEq>(
    b: usize,
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    match (cur.next("a return")?, &tables.terms[b]) {
        (Stmt::Return(x), Some(w)) if x == w => Ok(()),
        _ => err(Clause::Own, format!("return of block {b} differs")),
    }
}

/// A `while` states the first block of `body` by its test alone; a `do` prints
/// the body of the last one and then asks its test.
fn compare_loop<B: PartialEq, T: PartialEq>(
    (item, form, body): (&Item, LoopForm, &[Item]),
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    if item.label {
        cur.expect_label(item.b)?;
    }
    let Stmt::Loop { test, body: got } = cur.next("a loop")? else {
        return err(Clause::Own, format!("no loop starts at block {}", item.b));
    };
    let (asked, rest, got_test) = match (form, test) {
        (LoopForm::Forever, LoopTest::Forever) => return compare(body, tables, got),
        (LoopForm::While, LoopTest::While { cond, negated }) => {
            (body.first(), body.get(1..), (cond, *negated))
        }
        (LoopForm::DoWhile, LoopTest::DoWhile { cond, negated }) => {
            let rest = body.split_last().map(|(_, rest)| rest);
            (body.last(), rest, (cond, *negated))
        }
        _ => {
            return err(
                Clause::Eval,
                format!("the loop at block {} is no {form:?}", item.b),
            );
        }
    };
    let (Some(asked), Some(rest)) = (asked, rest) else {
        return err(Clause::Malformed, "a loop without a block");
    };
    let Tail::If { negated, .. } = asked.term else {
        return err(Clause::Malformed, format!("block {} is no test", asked.b));
    };
    // The item says when to leave, the loop when to stay.
    compare_test(asked.b, !negated, tables, got_test)?;
    let mut inside = Cursor::new(got);
    compare_items(rest, tables, &mut inside)?;
    if form == LoopForm::DoWhile {
        compare_head(asked, tables, &mut inside)?;
    }
    inside.expect_end()
}

fn compare_item<B: PartialEq, T: PartialEq>(
    item: &Item,
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    if let Tail::Loop { form, body } = &item.term {
        return compare_loop((item, *form, body), tables, cur);
    }
    if item.b == JUMP_ITEM {
        return match item.term {
            Tail::Leave(to) => compare_return(to, tables, cur),
            _ => cur.expect_jump(&item.term),
        };
    }
    compare_head(item, tables, cur)?;
    match &item.term {
        Tail::Fall => Ok(()),
        Tail::Goto(_) | Tail::Break | Tail::Continue => cur.expect_jump(&item.term),
        Tail::Leave(to) => compare_return(*to, tables, cur),
        Tail::Ret => compare_return(item.b, tables, cur),
        Tail::If {
            negated,
            then_,
            else_,
        } => compare_if(item.b, (*negated, then_, else_), tables, cur),
        Tail::Switch(arms) => compare_switch(item.b, arms, tables, cur),
        Tail::Loop { .. } => err(Clause::Malformed, "a loop is no block"),
    }
}

fn compare_items<B: PartialEq, T: PartialEq>(
    items: &[Item],
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    let mut items = items.iter();
    items.try_for_each(|item| compare_item(item, tables, cur))
}

/// The statements are the items and nothing more.
fn compare<B: PartialEq, T: PartialEq>(
    items: &[Item],
    tables: &Tables<B, T>,
    got: &[Stmt<B, T>],
) -> Result<(), CheckError> {
    let mut cur = Cursor::new(got);
    compare_items(items, tables, &mut cur)?;
    cur.expect_end()
}

// ---- C-edge / C-cont: rebuild the CFG from textual flow ------------------

/// Where control goes from the places around a list of items.
#[derive(Clone, Copy, Default)]
struct Around {
    /// From the end of the list.
    end: Option<usize>,
    /// From a `break`. `None` where it would not leave a loop: outside of any,
    /// and in a `switch` of the loop, which it would leave instead.
    broken: Option<usize>,
    /// From a `continue`. `None` outside of any loop, and in a `do`, whose
    /// test it would go to instead of a block.
    next_round: Option<usize>,
}

impl Around {
    fn ending_in(self, end: Option<usize>) -> Around {
        Around { end, ..self }
    }

    /// Where a statement that only jumps goes.
    fn jumped(&self, term: &Tail) -> Option<usize> {
        match term {
            Tail::Goto(l) | Tail::Leave(l) => Some(*l),
            Tail::Break => self.broken,
            Tail::Continue => self.next_round,
            _ => None,
        }
    }
}

/// The block that running `list` starts at.
fn first(list: &[Item], around: Around) -> Option<usize> {
    match list.first() {
        Some(Item {
            term: Tail::Loop { body, .. },
            ..
        }) => first(body, Around::default()),
        Some(item) if item.b == JUMP_ITEM => around.jumped(&item.term),
        Some(item) => Some(item.b),
        None => around.end,
    }
}

struct Realized {
    edge: Edge,
    to: Option<usize>,
    fall: bool,
    in_if: bool,
}

impl Realized {
    fn plain(src: usize, to: Option<usize>, fall: bool) -> Realized {
        Realized {
            edge: Edge { src, slot: 0 },
            to,
            fall,
            in_if: false,
        }
    }

    fn case(src: usize, slot: u32, to: Option<usize>) -> Realized {
        Realized {
            edge: Edge { src, slot },
            to,
            fall: false,
            in_if: false,
        }
    }

    fn in_if(src: usize, slot: u32, to: Option<usize>) -> Realized {
        Realized {
            edge: Edge { src, slot },
            to,
            fall: false,
            in_if: true,
        }
    }
}

fn flow(list: &[Item], around: Around, out: &mut Vec<Realized>) {
    for (i, item) in list.iter().enumerate().filter(|(_, i)| i.b != JUMP_ITEM) {
        let rest = first(&list[i + 1..], around);
        let nested = around.ending_in(rest);
        match &item.term {
            Tail::Fall => out.push(Realized::plain(item.b, rest, true)),
            jump @ (Tail::Goto(_) | Tail::Break | Tail::Continue | Tail::Leave(_)) => {
                out.push(Realized::plain(item.b, around.jumped(jump), false))
            }
            Tail::Ret => {}
            Tail::If {
                negated,
                then_,
                else_,
            } => {
                let (ts, es) = if *negated { (1, 0) } else { (0, 1) };
                out.push(Realized::in_if(item.b, ts, first(then_, nested)));
                out.push(Realized::in_if(item.b, es, first(else_, nested)));
                flow(then_, nested, out);
                flow(else_, nested, out);
            }
            Tail::Switch(arms) => {
                let nested = Around {
                    broken: None,
                    ..nested
                };
                for (slot, (_, arm)) in (0u32..).zip(arms) {
                    out.push(Realized::case(item.b, slot, first(arm, nested)));
                    flow(arm, nested, out);
                }
            }
            Tail::Loop { form, body } => {
                let top = first(body, Around::default());
                let nested = Around {
                    end: top,
                    broken: rest,
                    next_round: top.filter(|_| *form != LoopForm::DoWhile),
                };
                flow(body, nested, out);
            }
        }
    }
}

// ---- C-own and C-scope ---------------------------------------------------

/// The lists nested in one item.
fn nested_lists(term: &Tail) -> Vec<&[Item]> {
    match term {
        Tail::If { then_, else_, .. } => vec![then_, else_],
        Tail::Switch(arms) => arms.iter().map(|(_, arm)| arm.as_slice()).collect(),
        Tail::Loop { body, .. } => vec![body],
        Tail::Fall | Tail::Goto(_) | Tail::Break | Tail::Continue | Tail::Leave(_) | Tail::Ret => {
            Vec::new()
        }
    }
}

fn count(list: &[Item], seen: &mut Vec<usize>) {
    for item in list {
        seen.extend(item.is_block().then_some(item.b));
        for nested in nested_lists(&item.term) {
            count(nested, seen);
        }
    }
}

/// Which statements would reach a loop from a list.
#[derive(Clone, Copy, Default)]
struct Legal {
    breaks: bool,
    continues: bool,
}

impl Legal {
    /// The same for the lists nested in an item.
    fn inside(self, term: &Tail) -> Legal {
        match term {
            Tail::Loop { .. } => Legal {
                breaks: true,
                continues: true,
            },
            Tail::Switch(_) => Legal {
                breaks: false,
                ..self
            },
            _ => self,
        }
    }
}

/// Every `goto` sees its label, and every `break` and `continue` its loop. The
/// flow says so too, but only of those that control reaches. `visible` has the
/// blocks with a label in a list around this one; no block has two.
fn scope(list: &[Item], legal: Legal, visible: &mut [bool]) -> Result<(), CheckError> {
    let labels = || list.iter().filter(|i| i.b != JUMP_ITEM && i.label);
    labels().for_each(|i| visible[i.b] = true);
    for item in list {
        if let Tail::Goto(l) = &item.term
            && !visible[*l]
        {
            return err(
                Clause::Scope,
                format!("goto {l} has no label in an enclosing or equal list"),
            );
        }
        let is_legal = match item.term {
            Tail::Break => legal.breaks,
            Tail::Continue => legal.continues,
            _ => true,
        };
        if !is_legal {
            return err(Clause::Scope, "a break or continue belongs to no loop");
        }
        for nested in nested_lists(&item.term) {
            scope(nested, legal.inside(&item.term), visible)?;
        }
    }
    labels().for_each(|i| visible[i.b] = false);
    Ok(())
}

/// Why a realized edge is not the CFG's edge.
fn explain_mismatch(cfg: &Cfg, r: &Realized, want: Option<usize>) -> CheckError {
    let src = r.edge.src;
    let (clause, detail) = if r.fall && r.to.is_none() {
        (Clause::Cont, format!("block {src} falls off the end"))
    } else if r.fall {
        (
            Clause::Cont,
            format!("block {src} falls into {:?}, wants {want:?}", r.to),
        )
    } else if r.in_if && cfg.edge_target(sibling(r.edge)) == r.to {
        // Polarity: the sibling edge would have matched.
        (
            Clause::Pol,
            format!("edge {:?} realized as its sibling", r.edge),
        )
    } else {
        (
            Clause::Edge,
            format!("edge {:?} goes to {:?}, wants {want:?}", r.edge, r.to),
        )
    };
    CheckError { clause, detail }
}

fn sibling(e: Edge) -> Edge {
    Edge {
        src: e.src,
        slot: 1 - e.slot,
    }
}

/// A loop's label names the block its body starts at.
fn check_loop_heads(items: &[Item]) -> Result<(), CheckError> {
    for item in items {
        if let Tail::Loop { body, .. } = &item.term
            && first(body, Around::default()) != Some(item.b)
        {
            return err(
                Clause::Malformed,
                format!("no loop starts at block {}", item.b),
            );
        }
        for nested in nested_lists(&item.term) {
            check_loop_heads(nested)?;
        }
    }
    Ok(())
}

/// C-own: every block appears at most once, and a block may be absent only if
/// it is a non-entry empty pure `Ret` block (whose every incoming edge is a `Leave`).
fn check_each_block_once<B, T>(
    cfg: &Cfg,
    tables: &Tables<B, T>,
    items: &[Item],
) -> Result<(), CheckError> {
    let mut seen = Vec::new();
    count(items, &mut seen);
    seen.sort_unstable();
    let mut present = vec![false; cfg.n()];
    for &b in &seen {
        if b >= cfg.n() || std::mem::replace(&mut present[b], true) {
            return err(Clause::Own, format!("blocks emitted: {seen:?}"));
        }
    }
    for (b, &is_present) in present.iter().enumerate() {
        if !is_present {
            let may_omit = !cfg.entries().contains(&b)
                && cfg.term(b) == Term::Ret
                && tables.empty[b]
                && tables.can_leave[b];
            if !may_omit {
                return err(Clause::Own, format!("block {b} is missing"));
            }
        }
    }
    Ok(())
}

/// Each region is entered at its first statement; that must be the entry it is
/// for (CLOSE: entry(H) = v0). Found by the mutation campaign: without this the
/// edge check alone accepts a program that starts in the wrong block.
fn check_entry_block(cfg: &Cfg, starts: &[Option<usize>]) -> Result<(), CheckError> {
    for (start, entry) in starts.iter().zip(cfg.entries()) {
        if *start != Some(*entry) {
            return err(
                Clause::Edge,
                format!("a region starts at block {start:?}, not the entry block {entry}"),
            );
        }
    }
    Ok(())
}

/// C-edge / C-cont: the realized edges are the CFG's edges.
fn check_realized_edges(cfg: &Cfg, realized: &[Realized]) -> Result<(), CheckError> {
    if realized.len() != cfg.all_edges().len() {
        return err(
            Clause::Edge,
            "the number of realized edges differs from the CFG",
        );
    }
    for r in realized {
        let want = cfg.edge_target(r.edge);
        if want.is_none() || r.to != want {
            return Err(explain_mismatch(cfg, r, want));
        }
    }
    Ok(())
}

/// Accept iff the emitted statements are exactly the certificate's program
/// over the table's bodies, and that program realizes exactly the CFG. Region
/// `i` of `cert` is the one entered at `cfg.entries()[i]`.
pub fn check<B: PartialEq, T: PartialEq>(
    cfg: &Cfg,
    tables: &Tables<B, T>,
    cert: &[Rc<Region>],
    emitted: &[Stmt<B, T>],
) -> Result<(), CheckError> {
    let sizes = [
        tables.bodies.len(),
        tables.terms.len(),
        tables.cases.len(),
        tables.empty.len(),
        tables.can_leave.len(),
    ];
    if sizes != [cfg.n(); 5] {
        return err(Clause::Prov, "the body table does not cover every block");
    }
    if cert.len() != cfg.entries().len() {
        return err(
            Clause::Malformed,
            "the certificate does not have one region per entry",
        );
    }
    // Entries after the first have a label, whether or not a `goto` needs it.
    let mut targeted = vec![false; cfg.n()];
    let later_entries = cfg.entries().iter().skip(1);
    later_entries.for_each(|&b| targeted[b] = true);
    for region in cert {
        scan_targets(cfg, region, &mut targeted)?;
    }
    let expander = Expander {
        cfg,
        targeted: targeted.into_iter().map(Cell::new).collect(),
        empty: &tables.empty,
        can_leave: &tables.can_leave,
    };
    let mut starts = Vec::with_capacity(cert.len());
    let mut realized = Vec::new();
    let mut items = Vec::new();
    for region in cert {
        let list = expander.region(region)?;
        starts.push(first(&list, Around::default()));
        flow(&list, Around::default(), &mut realized);
        items.extend(list);
    }
    // C-own / C-prov / C-pol / C-eval: the text is the expansion.
    compare(&items, tables, emitted)?;
    check_each_block_once(cfg, tables, &items)?;
    check_loop_heads(&items)?;
    check_entry_block(cfg, &starts)?;
    check_realized_edges(cfg, &realized)?;
    // C-scope.
    scope(&items, Legal::default(), &mut vec![false; cfg.n()])
}
