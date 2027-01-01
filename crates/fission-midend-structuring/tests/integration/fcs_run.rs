//! Running what FCS emits, for tests.
//!
//! The judge here is a run, not the checker: an interpreter of the emitted
//! statements that knows C's `while`, `switch`, `break`, `continue` and `goto`
//! takes the same decisions as a walk over the original graph, and both must
//! visit the same blocks in the same order.
//!
//! [`random_program`] draws programs with loops, together with the graph each
//! one is a program of. It reads the text by itself: what it says about an edge
//! is not what the checker says.

use std::rc::Rc;

use fission_midend_structuring::fcs::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Term};
use fission_midend_structuring::fcs::emit::{CaseTable, LoopTest, Stmt, Tables};

use crate::fcs::Rng;

pub type St = Stmt<usize, usize>;

/// Block `b` has body `b`, which prints something, and terminator `b`. A
/// `switch` goes to its `i`-th target for the value `i`, to the last one by
/// default.
pub fn tables(cfg: &Cfg) -> Tables<usize, usize> {
    tables_with_empty(cfg, &[])
}

/// The same, the bodies of the blocks in `empty` printing nothing. Where such a
/// body stands it is a [`Stmt::Body`] like any other, so that a run records the
/// block.
pub fn tables_with_empty(cfg: &Cfg, empty: &[usize]) -> Tables<usize, usize> {
    tables_with_leave(cfg, empty, &[])
}

pub fn tables_with_leave(cfg: &Cfg, empty: &[usize], can_leave: &[usize]) -> Tables<usize, usize> {
    let cases = |b| match cfg.term(b) {
        Term::Switch(targets) => {
            let values: Vec<(i64, usize)> = (0..).zip(targets.iter().copied()).collect();
            let default = values.last().map(|&(_, to)| to);
            Some(CaseTable::new(values, default))
        }
        _ => None,
    };
    Tables {
        bodies: (0..cfg.n()).collect(),
        terms: (0..cfg.n()).map(Some).collect(),
        cases: (0..cfg.n()).map(cases).collect(),
        empty: (0..cfg.n()).map(|b| empty.contains(&b)).collect(),
        can_leave: (0..cfg.n())
            .map(|b| can_leave.contains(&b) && empty.contains(&b) && cfg.term(b) == Term::Ret)
            .collect(),
    }
}

// ---- running both sides ---------------------------------------------------

/// Which way a decision goes: any function of the block and of how often it
/// was asked before, the same one on both sides.
#[derive(Clone)]
pub struct Choices {
    seed: u64,
    asked: Vec<u64>,
}

impl Choices {
    pub fn new(seed: u64, n: usize) -> Choices {
        Choices {
            seed,
            asked: vec![0; n],
        }
    }

    fn choose(&mut self, b: usize, ways: usize) -> usize {
        self.asked[b] += 1;
        let mut x = self.seed ^ (b as u64 * 0x9E37_79B9) ^ (self.asked[b] << 40);
        x = (x ^ (x >> 31)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x = (x ^ (x >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((x ^ (x >> 32)) % ways as u64) as usize
    }
}

/// A run is cut off after this many blocks.
const STEPS: usize = 60;

/// The blocks the graph visits from `cfg.entries()[entry]`.
pub fn walked(cfg: &Cfg, entry: usize, mut choices: Choices) -> Vec<usize> {
    let mut b = cfg.entries()[entry];
    let mut trace = vec![b];
    while trace.len() < STEPS {
        let ways = cfg.term(b).targets();
        b = match ways.len() {
            0 => break,
            1 => ways[0],
            n => ways[choices.choose(b, n)],
        };
        trace.push(b);
    }
    trace
}

/// How a statement list was left.
#[derive(Debug, PartialEq)]
enum Left {
    End,
    Break,
    Continue,
    Goto(usize),
    /// By `return`, or the run is long enough.
    Over,
}

struct Machine<'a> {
    cfg: &'a Cfg,
    choices: Choices,
    trace: Vec<usize>,
}

impl Machine<'_> {
    /// Run a list from its start.
    fn list(&mut self, list: &[St]) -> Left {
        self.list_from(list, 0)
    }

    /// Run a list from position `at`, following a `goto` to a label in it.
    fn list_from(&mut self, list: &[St], mut at: usize) -> Left {
        while let Some(stmt) = list.get(at) {
            at += 1;
            match self.stmt(stmt) {
                Left::End => {}
                Left::Goto(l) => match label_in(list, l) {
                    Some(label) => at = label,
                    None => return Left::Goto(l),
                },
                left => return left,
            }
        }
        Left::End
    }

    fn stmt(&mut self, stmt: &St) -> Left {
        match stmt {
            Stmt::Label(_) => Left::End,
            Stmt::Body(_) if self.trace.len() == STEPS => Left::Over,
            Stmt::Body(b) => {
                self.trace.push(*b);
                Left::End
            }
            Stmt::Goto(l) => Left::Goto(*l),
            Stmt::Break => Left::Break,
            Stmt::Continue => Left::Continue,
            Stmt::Return(r) => {
                if self.trace.last() != Some(r) && self.trace.len() < STEPS {
                    self.trace.push(*r);
                }
                Left::Over
            }
            Stmt::If {
                cond,
                negated,
                then_,
                else_,
            } => match self.holds(*cond, *negated) {
                true => self.list(then_),
                false => self.list(else_),
            },
            Stmt::Switch { selector, cases } => {
                let ways = self.cfg.term(*selector).targets().len();
                let value = self.choices.choose(*selector, ways) as i64;
                let listed = cases.iter().find(|c| c.values.contains(&value));
                let case = listed.or_else(|| cases.iter().find(|c| c.is_default));
                // As C has it: a `break` in here ends the `switch`.
                match case.map_or(Left::End, |case| self.list(&case.body)) {
                    Left::Break => Left::End,
                    left => left,
                }
            }
            Stmt::Loop { test, body } => self.rounds(test, body),
        }
    }

    /// Whether the test of block `cond` holds this time.
    fn holds(&mut self, cond: usize, negated: bool) -> bool {
        (self.choices.choose(cond, 2) == 0) != negated
    }

    /// Run a loop's body until something leaves the loop. A `while` test is all
    /// that is printed of its block, so asking it visits the block; the block of
    /// a `do` test stands in the body. A `continue` goes to either test.
    fn rounds(&mut self, test: &LoopTest<usize>, body: &[St]) -> Left {
        loop {
            if self.trace.len() == STEPS {
                return Left::Over;
            }
            if let LoopTest::While { cond, negated } = test {
                self.trace.push(*cond);
                if !self.holds(*cond, *negated) {
                    return Left::End;
                }
            }
            match self.list(body) {
                Left::End | Left::Continue => {}
                Left::Break => return Left::End,
                left => return left,
            }
            if let LoopTest::DoWhile { cond, negated } = test
                && !self.holds(*cond, *negated)
            {
                return Left::End;
            }
        }
    }
}

fn label_in(list: &[St], block: usize) -> Option<usize> {
    list.iter().position(|s| *s == Stmt::Label(block))
}

/// The blocks `stmts` visit from `cfg.entries()[entry]`: from the first
/// statement for entry 0, from the entry's label for a later one.
pub fn ran(cfg: &Cfg, stmts: &[St], entry: usize, choices: Choices) -> Vec<usize> {
    let mut machine = Machine {
        cfg,
        choices,
        trace: Vec::new(),
    };
    let start = match entry {
        0 => 0,
        later => label_in(stmts, cfg.entries()[later]).expect("a later entry has a label"),
    };
    let left = machine.list_from(stmts, start);
    assert_eq!(left, Left::Over, "a run ends in a return: {stmts:?}");
    machine.trace
}

/// Whether every tried run of `stmts`, `runs` from each entry, is the graph's.
pub fn follows(cfg: &Cfg, stmts: &[St], runs: u64) -> bool {
    (0..cfg.entries().len()).all(|entry| {
        (0..runs).all(|seed| {
            let choices = Choices::new(seed * 0x1234_5677, cfg.n());
            ran(cfg, stmts, entry, choices.clone()) == walked(cfg, entry, choices)
        })
    })
}

// ---- reading the output ---------------------------------------------------

/// The statements as one line, for a test to state a shape.
pub fn shape(stmts: &[St]) -> String {
    let not = |negated: &bool| if *negated { "!" } else { "" };
    let one = |s: &St| match s {
        Stmt::Label(b) => format!("L{b}:"),
        Stmt::Body(b) => format!("{b}"),
        Stmt::Goto(b) => format!("goto {b}"),
        Stmt::Break => "break".into(),
        Stmt::Continue => "continue".into(),
        Stmt::Return(_) => "return".into(),
        Stmt::If {
            negated,
            then_,
            else_,
            ..
        } => {
            let not = not(negated);
            match else_.is_empty() {
                true => format!("if{not}({})", shape(then_)),
                false => format!("if{not}({} | {})", shape(then_), shape(else_)),
            }
        }
        Stmt::Switch { cases, .. } => {
            let arms: Vec<String> = cases.iter().map(|c| shape(&c.body)).collect();
            format!("switch({})", arms.join(" | "))
        }
        Stmt::Loop { test, body } => {
            let body = shape(body);
            match test {
                LoopTest::Forever => format!("loop({body})"),
                LoopTest::While { cond, negated } => {
                    format!("while {}{cond}({body})", not(negated))
                }
                LoopTest::DoWhile { cond, negated } => {
                    format!("do({body}) while {}{cond}", not(negated))
                }
            }
        }
    };
    stmts.iter().map(one).collect::<Vec<_>>().join(" ")
}

// ---- changing a certificate ------------------------------------------------

/// `r` with every jump rewritten by `exits` and every loop by `loops`, inner
/// loops first.
fn rewritten(
    r: &Region,
    exits: &dyn Fn(Exit) -> Exit,
    loops: &dyn Fn(LoopForm, &Rc<Region>, After) -> Region,
) -> Region {
    let nested = |r: &Rc<Region>| Rc::new(rewritten(r, exits, loops));
    let arm = |a: &Arm| match a {
        Arm::Nested(r) => Arm::Nested(nested(r)),
        Arm::Transfer(exit) => Arm::Transfer(exits(*exit)),
    };
    match r {
        Region::Basic { block, exit } => Region::Basic {
            block: *block,
            exit: exits(*exit),
        },
        Region::Return(b) => Region::Return(*b),
        Region::Conditional { block, t, f } => Region::Conditional {
            block: *block,
            t: arm(t),
            f: arm(f),
        },
        Region::Switch { block, arms } => Region::Switch {
            block: *block,
            arms: arms.iter().map(arm).collect(),
        },
        Region::Sequence(items) => Region::Sequence(items.iter().map(nested).collect()),
        Region::Loop { form, body, after } => loops(*form, &nested(body), *after),
    }
}

/// Every way out of a block that is not a nested arm, rewritten by `edit`.
pub fn with_exits(r: &Region, edit: &dyn Fn(Exit) -> Exit) -> Region {
    rewritten(r, edit, &|form, body, after| Region::Loop {
        form,
        body: Rc::clone(body),
        after,
    })
}

/// Every loop rewritten by `edit`, inner loops first.
pub fn with_loops(r: &Region, edit: &dyn Fn(LoopForm, &Rc<Region>, After) -> Region) -> Region {
    rewritten(r, &|exit| exit, edit)
}

/// The regions of `items` in a row; one alone is itself.
pub fn in_a_row(mut items: Vec<Rc<Region>>) -> Rc<Region> {
    match items.len() {
        1 => items.remove(0),
        _ => Rc::new(Region::Sequence(items)),
    }
}

// ---- random programs -------------------------------------------------------

/// How control leaves a place in a drafted text.
#[derive(Clone, Copy)]
enum Way {
    Fall,
    Break,
    Continue,
    /// To one of the blocks a label can be seen of from there: this number,
    /// modulo how many there are.
    Goto(usize),
}

/// One statement of a drafted text: a block and what it ends in, or a loop and
/// the way on behind it.
enum Piece {
    Block(usize, Ending),
    Loop(Wish, Vec<Piece>, Way),
}

/// Which form a loop takes if its text allows both tests. `None`: neither, even
/// if it could.
type Wish = Option<LoopForm>;

enum Ending {
    Jump(Way),
    Return,
    Cond([Branch; 2]),
    Switch(Vec<Branch>),
}

enum Branch {
    Leaves(Way),
    Holds(Vec<Piece>),
}

/// The block that running a piece starts at.
fn head(piece: &Piece) -> usize {
    match piece {
        Piece::Block(b, _) => *b,
        Piece::Loop(_, body, _) => head(&body[0]),
    }
}

/// The block of a piece that only decides between going on and leaving the loop
/// around it.
fn asks_to_go_on(piece: &Piece) -> Option<usize> {
    use Branch::Leaves;
    match piece {
        Piece::Block(b, Ending::Cond([Leaves(Way::Fall), Leaves(Way::Break)]))
        | Piece::Block(b, Ending::Cond([Leaves(Way::Break), Leaves(Way::Fall)])) => Some(*b),
        _ => None,
    }
}

/// Whether a `continue` in `list` belongs to the loop around it.
fn continues(list: &[Piece]) -> bool {
    let is_one = |way: &Way| matches!(way, Way::Continue);
    let in_branch = |branch: &Branch| match branch {
        Branch::Leaves(way) => is_one(way),
        Branch::Holds(list) => continues(list),
    };
    list.iter().any(|piece| match piece {
        Piece::Loop(_, _, way) | Piece::Block(_, Ending::Jump(way)) => is_one(way),
        Piece::Block(_, Ending::Return) => false,
        Piece::Block(_, Ending::Cond(arms)) => arms.iter().any(in_branch),
        Piece::Block(_, Ending::Switch(arms)) => arms.iter().any(in_branch),
    })
}

/// How deep lists stand in one another.
const DEPTH: usize = 4;

/// Where a list is drawn.
#[derive(Clone, Copy, Default)]
struct Within {
    depth: usize,
    /// Whether a `break`, or a `continue`, would reach a loop from here.
    may_break: bool,
    may_continue: bool,
}

/// Draws a text, its blocks numbered in the order they stand in.
struct Drafter<'a> {
    rng: &'a mut Rng,
    next: usize,
}

impl Drafter<'_> {
    /// `falls` in 8 fall through; the others jump, wherever that is legal.
    fn way(&mut self, within: Within, falls: usize) -> Way {
        if self.rng.below(8) < falls {
            return Way::Fall;
        }
        match self.rng.below(5) {
            0 | 1 if within.may_break => Way::Break,
            2 | 3 if within.may_continue => Way::Continue,
            _ => Way::Goto(self.rng.below(1 << 16)),
        }
    }

    /// A list of exactly `blocks` blocks.
    fn list(&mut self, blocks: usize, within: Within) -> Vec<Piece> {
        let mut left = blocks;
        let mut list = Vec::new();
        while left > 0 {
            let before = self.next;
            list.push(self.piece(left, within));
            left -= self.next - before;
        }
        list
    }

    /// The body of a loop, of exactly `blocks` blocks: often with a test of the
    /// loop first or last.
    fn body(&mut self, blocks: usize, within: Within) -> Vec<Piece> {
        let mut list = Vec::new();
        let mut left = blocks;
        if self.rng.below(2) == 0 {
            list.push(self.loop_test());
            left -= 1;
        }
        let ends_in_a_test = left > 0 && self.rng.below(2) == 0;
        left -= usize::from(ends_in_a_test);
        list.extend(self.list(left, within));
        if ends_in_a_test {
            list.push(self.loop_test());
        }
        list
    }

    fn loop_test(&mut self) -> Piece {
        let b = self.next;
        self.next += 1;
        let mut arms = [Branch::Leaves(Way::Fall), Branch::Leaves(Way::Break)];
        if self.rng.below(2) == 0 {
            arms.reverse();
        }
        Piece::Block(b, Ending::Cond(arms))
    }

    /// Half of the loops take a form with a test if they can.
    fn wish(&mut self) -> Wish {
        [None, None, Some(LoopForm::While), Some(LoopForm::DoWhile)][self.rng.below(4)]
    }

    /// A piece of at most `left` blocks. The text ends in a `return`.
    fn piece(&mut self, left: usize, within: Within) -> Piece {
        let ends_the_text = within.depth == 0 && left == 1;
        let may_nest = within.depth < DEPTH && !ends_the_text;
        let kind = self.rng.below(10);
        if kind < 3 && may_nest {
            let most = left - usize::from(within.depth == 0);
            let blocks = 1 + self.rng.below(most);
            let inside = Within {
                depth: within.depth + 1,
                may_break: true,
                may_continue: true,
            };
            let body = self.body(blocks, inside);
            return Piece::Loop(self.wish(), body, self.way(within, 6));
        }
        let b = self.next;
        self.next += 1;
        let ending = match kind {
            _ if ends_the_text => Ending::Return,
            3..=6 if may_nest => self.cond(left - 1, within),
            7 if may_nest => self.switch(left - 1, within),
            8 if self.rng.below(4) == 0 => Ending::Return,
            // What follows a jump is reached by a label only.
            _ => Ending::Jump(self.way(within, if left == 1 { 5 } else { 7 })),
        };
        Piece::Block(b, ending)
    }

    /// An arm of at most `left` blocks.
    fn branch(&mut self, left: usize, within: Within) -> Branch {
        if left == 0 || self.rng.below(2) == 0 {
            return Branch::Leaves(self.way(within, 3));
        }
        let blocks = 1 + self.rng.below(left.min(4));
        let depth = within.depth + 1;
        Branch::Holds(self.list(blocks, Within { depth, ..within }))
    }

    fn cond(&mut self, left: usize, within: Within) -> Ending {
        let end = self.next + left;
        let t = self.branch(end - self.next, within);
        let f = self.branch(end - self.next, within);
        Ending::Cond([t, f])
    }

    fn switch(&mut self, left: usize, within: Within) -> Ending {
        let end = self.next + left;
        // A `break` in there would leave the `switch`.
        let inside = Within {
            may_break: false,
            ..within
        };
        let arms = 2 + self.rng.below(3);
        let arm = |_| self.branch(end - self.next, inside);
        Ending::Switch((0..arms).map(arm).collect())
    }
}

/// Where control goes from around a piece; `None` where the text ends, or no
/// loop is there to leave or to repeat.
#[derive(Clone, Copy, Default)]
struct Place {
    end: Option<usize>,
    broken: Option<usize>,
    again: Option<usize>,
}

/// Reads a drafted text: the certificate that says the same, and where each
/// block's edges go. `None` where control falls off the end of the text, or two
/// arms of a `switch` lead to one block.
struct Reader<'a> {
    terms: Vec<Option<Term>>,
    /// The blocks whose bodies print nothing.
    empty: &'a [usize],
    /// The first block of each piece of the lists around.
    visible: Vec<usize>,
}

impl Reader<'_> {
    fn target(&self, way: Way, place: Place) -> Option<usize> {
        match way {
            Way::Fall => place.end,
            Way::Break => place.broken,
            Way::Continue => place.again,
            Way::Goto(any) => Some(self.visible[any % self.visible.len()]),
        }
    }

    fn list(&mut self, list: &[Piece], place: Place) -> Option<Rc<Region>> {
        let around = self.visible.len();
        self.visible.extend(list.iter().map(head));
        let mut items = Vec::with_capacity(list.len());
        for (i, piece) in list.iter().enumerate() {
            let end = list.get(i + 1).map(head).or(place.end);
            items.push(Rc::new(self.piece(piece, Place { end, ..place })?));
        }
        self.visible.truncate(around);
        Some(in_a_row(items))
    }

    fn piece(&mut self, piece: &Piece, place: Place) -> Option<Region> {
        let (b, ending) = match piece {
            Piece::Block(b, ending) => (*b, ending),
            Piece::Loop(wish, body, way) => {
                return self.repeated(self.form(*wish, body), (body, *way), place);
            }
        };
        let (term, region) = match ending {
            Ending::Return => (Term::Ret, Region::Return(b)),
            Ending::Jump(way) => {
                let exit = exit(*way, Edge { src: b, slot: 0 });
                let term = Term::Br(self.target(*way, place)?);
                (term, Region::Basic { block: b, exit })
            }
            Ending::Cond([t, f]) => {
                let (to_t, to_f) = (self.starts(t, place)?, self.starts(f, place)?);
                let region = Region::Conditional {
                    block: b,
                    t: self.arm(t, Edge { src: b, slot: 0 }, place)?,
                    f: self.arm(f, Edge { src: b, slot: 1 }, place)?,
                };
                (Term::Cond(to_t, to_f), region)
            }
            Ending::Switch(branches) => {
                let inside = Place {
                    broken: None,
                    ..place
                };
                self.switch(b, branches, inside)?
            }
        };
        self.terms[b] = Some(term);
        Some(region)
    }

    /// The form the text of a loop allows: a `while` prints nothing of the
    /// block it asks, and the `continue` of a `do` would skip the last block.
    fn form(&self, wish: Wish, body: &[Piece]) -> LoopForm {
        let Some(wish) = wish else {
            return LoopForm::Forever;
        };
        let is_empty = |b| self.empty.contains(&b);
        let first = asks_to_go_on(&body[0]).is_some_and(is_empty);
        let last = asks_to_go_on(&body[body.len() - 1]).is_some() && !continues(body);
        match (first, last) {
            (true, true) => wish,
            (true, false) => LoopForm::While,
            (false, true) => LoopForm::DoWhile,
            (false, false) => LoopForm::Forever,
        }
    }

    fn repeated(
        &mut self,
        form: LoopForm,
        (body, way): (&[Piece], Way),
        place: Place,
    ) -> Option<Region> {
        let top = Some(head(&body[0]));
        let behind = self.target(way, place);
        let after = match way {
            Way::Fall => After::Flow,
            Way::Break => After::Break,
            Way::Continue => After::Continue,
            Way::Goto(_) => After::Goto(behind?),
        };
        let inside = Place {
            end: top,
            broken: behind,
            again: top,
        };
        Some(Region::Loop {
            form,
            body: self.list(body, inside)?,
            after,
        })
    }

    /// The slots of a `switch` are in the order of its targets.
    fn switch(&mut self, b: usize, branches: &[Branch], place: Place) -> Option<(Term, Region)> {
        let mut slots = Vec::new();
        for branch in branches {
            slots.push((self.starts(branch, place)?, branch));
        }
        slots.sort_by_key(|&(target, _)| target);
        let term = Term::switch(slots.iter().map(|&(target, _)| target));
        if term.targets().len() != slots.len() {
            return None;
        }
        let mut arms = Vec::new();
        for (slot, (_, branch)) in (0u32..).zip(slots) {
            arms.push(self.arm(branch, Edge { src: b, slot }, place)?);
        }
        Some((term, Region::Switch { block: b, arms }))
    }

    /// The block an arm starts at.
    fn starts(&self, branch: &Branch, place: Place) -> Option<usize> {
        match branch {
            Branch::Leaves(way) => self.target(*way, place),
            Branch::Holds(list) => Some(head(&list[0])),
        }
    }

    fn arm(&mut self, branch: &Branch, edge: Edge, place: Place) -> Option<Arm> {
        Some(match branch {
            Branch::Leaves(way) => Arm::Transfer(exit(*way, edge)),
            Branch::Holds(list) => Arm::Nested(self.list(list, place)?),
        })
    }
}

fn exit(way: Way, edge: Edge) -> Exit {
    match way {
        Way::Fall => Exit::Fallthrough(edge),
        Way::Break => Exit::Break(edge),
        Way::Continue => Exit::Continue(edge),
        Way::Goto(_) => Exit::Goto(edge),
    }
}

/// A random structured program of `blocks` blocks, the graph it is a program of,
/// and which blocks are empty: a third of them.
pub fn random_program(rng: &mut Rng, blocks: usize) -> (Cfg, Rc<Region>, Vec<usize>) {
    loop {
        let empty: Vec<usize> = (0..blocks).filter(|_| rng.below(3) == 0).collect();
        let mut drafter = Drafter { rng, next: 0 };
        let text = drafter.list(blocks, Within::default());
        let mut reader = Reader {
            terms: vec![None; blocks],
            empty: &empty,
            visible: Vec::new(),
        };
        let Some(region) = reader.list(&text, Place::default()) else {
            continue;
        };
        let terms = reader
            .terms
            .into_iter()
            .map(|t| t.expect("every block is read"));
        if let Ok(cfg) = Cfg::whole(terms.collect(), vec![0]) {
            return (cfg, region, empty);
        }
    }
}
