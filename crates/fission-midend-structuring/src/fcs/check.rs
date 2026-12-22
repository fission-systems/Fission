//! The local checker (RFC §7). Shares no code with the planner, the rules or
//! the materializer: it re-derives a block-tagged program from the
//! certificate and the body table, requires the emitted statements to equal
//! it, and rebuilds the CFG from the tagged program's textual flow.
//!
//! Provenance is the certificate's block index (decision Q4). The checker
//! never recovers a block from an emitted statement, so two blocks with
//! identical bodies cannot alias.
//!
//! It proves that the output realizes exactly the CFG's edges over unchanged
//! bodies. It does not prove that lowering was right (that is `verify`'s job).

use super::cert::{Arm, Edge, Exit, Region};
use super::cfg::{Cfg, Term};
use super::emit::{Stmt, Tables};
use super::view::{EdgeReturns, HostTables, HostTerm, View};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, negate_expr};

/// The clause of RFC §7 that rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clause {
    Own,
    Edge,
    Pol,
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

fn err<X>(clause: Clause, detail: impl Into<String>) -> Result<X, CheckError> {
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
    Ret,
    If {
        negated: bool,
        then_: Vec<Item>,
        else_: Vec<Item>,
    },
}

/// The pseudo block index of a one-statement `goto` list.
const GOTO_ITEM: usize = usize::MAX;

fn note_target(cfg: &Cfg, e: Edge, set: &mut u64) -> Result<(), CheckError> {
    match cfg.edge_target(e) {
        Some(t) => {
            *set |= 1 << t;
            Ok(())
        }
        None => err(Clause::Malformed, format!("edge {e:?} is not in the CFG")),
    }
}

fn goto_edge(a: &Arm) -> Option<Edge> {
    match a {
        Arm::Transfer(Exit::Goto(e)) => Some(*e),
        _ => None,
    }
}

fn nested_arm(a: &Arm) -> Option<&Region> {
    match a {
        Arm::Nested(n) => Some(n),
        _ => None,
    }
}

/// Every block that some `goto` targets, so those blocks get a label.
fn scan_targets(cfg: &Cfg, r: &Region, set: &mut u64) -> Result<(), CheckError> {
    match r {
        Region::Basic {
            exit: Exit::Goto(e),
            ..
        } => note_target(cfg, *e, set),
        Region::Basic { .. } | Region::Return(_) => Ok(()),
        Region::Conditional { t, f, .. } => {
            for e in [t, f].into_iter().filter_map(goto_edge) {
                note_target(cfg, e, set)?;
            }
            for n in [t, f].into_iter().filter_map(nested_arm) {
                scan_targets(cfg, n, set)?;
            }
            Ok(())
        }
        Region::Sequence(a, b) => {
            scan_targets(cfg, a, set)?;
            scan_targets(cfg, b, set)
        }
    }
}

fn expand_basic(
    cfg: &Cfg,
    block: usize,
    exit: &Exit,
    label: bool,
) -> Result<Vec<Item>, CheckError> {
    let Term::Br(_) = cfg.term(block) else {
        return err(Clause::Malformed, format!("block {block} is not a Br"));
    };
    let e0 = Edge {
        src: block,
        slot: 0,
    };
    let term = match exit {
        Exit::Fallthrough(e) if *e == e0 => Tail::Fall,
        Exit::Goto(e) if *e == e0 => Tail::Goto(cfg.edge_target(*e).unwrap()),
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
    targeted: u64,
}

impl Expander<'_> {
    /// One arm of a `Conditional`: `None` is the omitted (fallthrough) arm.
    fn arm(&self, block: usize, a: &Arm, slot: u8) -> Result<Option<Vec<Item>>, CheckError> {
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
            Arm::Transfer(Exit::Goto(e)) if *e != edge => {
                err(Clause::Pol, format!("goto names {e:?}, arm is {edge:?}"))
            }
            // The goto becomes a one-statement list: a pseudo item.
            Arm::Transfer(Exit::Goto(_)) => Ok(Some(vec![Item {
                b: GOTO_ITEM,
                label: false,
                term: Tail::Goto(want),
            }])),
        }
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

    fn region(&self, r: &Region) -> Result<Vec<Item>, CheckError> {
        let label = |b: usize| self.targeted & (1 << b) != 0;
        match r {
            Region::Basic { block, exit } => expand_basic(self.cfg, *block, exit, label(*block)),
            Region::Return(b) => expand_return(self.cfg, *b, label(*b)),
            Region::Conditional { block, t, f } => self.cond(*block, (t, f), label(*block)),
            Region::Sequence(a, b) => {
                let mut v = self.region(a)?;
                v.extend(self.region(b)?);
                Ok(v)
            }
        }
    }
}

fn expand(cfg: &Cfg, r: &Region, targeted: u64) -> Result<Vec<Item>, CheckError> {
    Expander { cfg, targeted }.region(r)
}

// ---- comparison with the emitted statements -----------------------------

/// A position in the emitted statements.
struct Cursor<'a, B, T> {
    got: &'a [Stmt<B, T>],
    pos: usize,
}

impl<'a, B, T> Cursor<'a, B, T> {
    fn next(&mut self, want: &str) -> Result<&'a Stmt<B, T>, CheckError> {
        let s = self.got.get(self.pos);
        self.pos += 1;
        match s {
            Some(s) => Ok(s),
            None => err(Clause::Own, format!("emitted statements end before {want}")),
        }
    }

    fn expect_goto(&mut self, l: usize) -> Result<(), CheckError> {
        match self.next("a goto")? {
            Stmt::Goto(x) if *x == l => Ok(()),
            _ => err(Clause::Edge, format!("expected goto {l}")),
        }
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
    if tables.terms[b].as_ref() != Some(cond) {
        return err(
            Clause::Pol,
            format!("test of block {b} is not the host's condition"),
        );
    }
    if *n2 != negated {
        return err(Clause::Pol, format!("polarity of block {b}"));
    }
    compare(then_, tables, t2)?;
    compare(else_, tables, e2)
}

/// The optional label and the body of one block.
fn compare_head<B: PartialEq, T: PartialEq>(
    item: &Item,
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    if item.label {
        match cur.next("a label")? {
            Stmt::Label(x) if *x == item.b => {}
            _ => return err(Clause::Scope, format!("expected label {}", item.b)),
        }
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

fn compare_item<B: PartialEq, T: PartialEq>(
    item: &Item,
    tables: &Tables<B, T>,
    cur: &mut Cursor<B, T>,
) -> Result<(), CheckError> {
    if let (GOTO_ITEM, Tail::Goto(l)) = (item.b, &item.term) {
        return cur.expect_goto(*l);
    }
    compare_head(item, tables, cur)?;
    match &item.term {
        Tail::Fall => Ok(()),
        Tail::Goto(l) => cur.expect_goto(*l),
        Tail::Ret => compare_return(item.b, tables, cur),
        Tail::If {
            negated,
            then_,
            else_,
        } => compare_if(item.b, (*negated, then_, else_), tables, cur),
    }
}

fn compare<B: PartialEq, T: PartialEq>(
    items: &[Item],
    tables: &Tables<B, T>,
    got: &[Stmt<B, T>],
) -> Result<(), CheckError> {
    let mut cur = Cursor { got, pos: 0 };
    for item in items {
        compare_item(item, tables, &mut cur)?;
    }
    if cur.pos != got.len() {
        return err(
            Clause::Own,
            "emitted statements continue past the certificate",
        );
    }
    Ok(())
}

// ---- C-edge / C-cont: rebuild the CFG from textual flow ------------------

fn first(list: &[Item], after: Option<usize>) -> Option<usize> {
    match list.first() {
        Some(Item {
            b: GOTO_ITEM,
            term: Tail::Goto(l),
            ..
        }) => Some(*l),
        Some(Item { b: GOTO_ITEM, .. }) => None,
        Some(i) => Some(i.b),
        None => after,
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

    fn in_if(src: usize, slot: u8, to: Option<usize>) -> Realized {
        Realized {
            edge: Edge { src, slot },
            to,
            fall: false,
            in_if: true,
        }
    }
}

fn flow(list: &[Item], after: Option<usize>, out: &mut Vec<Realized>) {
    for (i, item) in list.iter().enumerate().filter(|(_, i)| i.b != GOTO_ITEM) {
        let rest = first(&list[i + 1..], after);
        match &item.term {
            Tail::Fall => out.push(Realized::plain(item.b, rest, true)),
            Tail::Goto(l) => out.push(Realized::plain(item.b, Some(*l), false)),
            Tail::Ret => {}
            Tail::If {
                negated,
                then_,
                else_,
            } => {
                let (ts, es) = if *negated { (1, 0) } else { (0, 1) };
                out.push(Realized::in_if(item.b, ts, first(then_, rest)));
                out.push(Realized::in_if(item.b, es, first(else_, rest)));
                flow(then_, rest, out);
                flow(else_, rest, out);
            }
        }
    }
}

// ---- C-own and C-scope ---------------------------------------------------

fn count(list: &[Item], seen: &mut Vec<usize>) {
    for item in list.iter().filter(|i| i.b != GOTO_ITEM) {
        seen.push(item.b);
        if let Tail::If { then_, else_, .. } = &item.term {
            count(then_, seen);
            count(else_, seen);
        }
    }
}

fn scope(list: &[Item], visible: &mut Vec<u64>) -> Result<(), CheckError> {
    let here = list
        .iter()
        .filter(|i| i.b != GOTO_ITEM && i.label)
        .fold(0u64, |m, i| m | (1 << i.b));
    visible.push(here);
    for item in list {
        match &item.term {
            Tail::Goto(l) if !visible.iter().any(|m| m & (1 << l) != 0) => {
                return err(
                    Clause::Scope,
                    format!("goto {l} has no label in an enclosing or equal list"),
                );
            }
            Tail::If { then_, else_, .. } => {
                scope(then_, visible)?;
                scope(else_, visible)?;
            }
            _ => {}
        }
    }
    visible.pop();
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

/// C-own: every block appears exactly once.
fn check_each_block_once(cfg: &Cfg, items: &[Item]) -> Result<(), CheckError> {
    let mut seen = Vec::new();
    count(items, &mut seen);
    seen.sort_unstable();
    let want: Vec<usize> = (0..cfg.n()).collect();
    if seen != want {
        return err(Clause::Own, format!("blocks emitted: {seen:?}"));
    }
    Ok(())
}

/// The function is entered at its first statement; that must be block 0
/// (CLOSE: entry(H) = v0). Found by the mutation campaign: without this the
/// edge check alone accepts a program that starts in the wrong block.
fn check_entry_block(items: &[Item]) -> Result<(), CheckError> {
    match first(items, None) {
        Some(0) => Ok(()),
        other => err(
            Clause::Edge,
            format!("the program starts at block {other:?}, not the entry block 0"),
        ),
    }
}

/// C-edge / C-cont: the realized edges are the CFG's edges.
fn check_realized_edges(cfg: &Cfg, items: &[Item]) -> Result<(), CheckError> {
    let mut realized = Vec::new();
    flow(items, None, &mut realized);
    if realized.len() != cfg.all_edges().len() {
        return err(
            Clause::Edge,
            "the number of realized edges differs from the CFG",
        );
    }
    for r in &realized {
        let want = cfg.edge_target(r.edge);
        if want.is_none() || r.to != want {
            return Err(explain_mismatch(cfg, r, want));
        }
    }
    Ok(())
}

/// Accept iff the emitted statements are exactly the certificate's program
/// over the table's bodies, and that program realizes exactly the CFG.
pub fn check<B: PartialEq, T: PartialEq>(
    cfg: &Cfg,
    tables: &Tables<B, T>,
    cert: &Region,
    emitted: &[Stmt<B, T>],
) -> Result<(), CheckError> {
    if tables.bodies.len() != cfg.n() || tables.terms.len() != cfg.n() {
        return err(Clause::Prov, "the body table does not cover every block");
    }
    let mut targeted = 0u64;
    scan_targets(cfg, cert, &mut targeted)?;
    let items = expand(cfg, cert, targeted)?;
    // C-own / C-prov / C-pol / C-eval: the text is the expansion.
    compare(&items, tables, emitted)?;
    check_each_block_once(cfg, &items)?;
    check_entry_block(&items)?;
    check_realized_edges(cfg, &items)?;
    // C-scope.
    scope(&items, &mut Vec::new())
}

// ---- the view -------------------------------------------------------------

/// A view next to the original function, as [`check_view`] compares them.
struct Comparison<'a> {
    view: &'a View,
    cfg: &'a Cfg,
    tables: &'a HostTables,
    own: &'a EdgeReturns,
}

/// What `if (test) return value;` at the end of a node says: which arm of
/// `cond` leaves, and with what.
fn read_guard<'a>(stmt: &'a PreHirStmt, cond: &PreHirExpr) -> Option<(u8, &'a PreHirStmt)> {
    let PreHirStmt::If {
        cond: test,
        then_body,
        else_body,
        ..
    } = stmt
    else {
        return None;
    };
    let slot = match test == cond {
        true => 0,
        false if *test == negate_expr(cond.clone()) => 1,
        false => return None,
    };
    match (then_body.as_slice(), else_body.is_empty()) {
        ([leaf], true) => Some((slot, leaf)),
        _ => None,
    }
}

impl Comparison<'_> {
    /// The edge `b -> x` is realized by the way out of node `at`: a `return`
    /// with the edge's own value, or the edge itself.
    fn leaves_by(&self, at: usize, b: usize, x: usize) -> bool {
        let view = self.view;
        match (self.own.get(&(b, x)), view.cfg.term(at)) {
            (Some(value), Term::Ret) => view.tables.terms[at].as_ref() == Some(value),
            (None, Term::Br(to)) => view.blocks[to] == x,
            _ => false,
        }
    }

    /// One arm of block `b` leaves by a guard at the end of node `at`, and the
    /// other is the node's way out.
    fn is_guarded(&self, at: usize, b: usize, targets: [usize; 2]) -> bool {
        let Some(HostTerm::Cond(cond, _)) = &self.tables.terms[b] else {
            return false;
        };
        let Some((last, rest)) = self.view.tables.bodies[at].split_last() else {
            return false;
        };
        let Some((slot, PreHirStmt::Return(value, _))) = read_guard(last, cond) else {
            return false;
        };
        let (left, other) = (targets[slot as usize], targets[1 - slot as usize]);
        let states_the_edge = matches!(
            self.own.get(&(b, left)),
            Some(HostTerm::Ret(want, _)) if want == value
        );
        states_the_edge && rest == self.tables.bodies[b] && self.leaves_by(at, b, other)
    }

    fn same_body(&self, at: usize, b: usize) -> bool {
        self.view.tables.bodies[at] == self.tables.bodies[b]
    }

    fn same_body_and_term(&self, at: usize, b: usize) -> bool {
        self.same_body(at, b) && self.view.tables.terms[at] == self.tables.terms[b]
    }

    /// The edge `b -> x` has no value of its own, and node `to` is block `x`.
    fn enters(&self, b: usize, x: usize, to: usize) -> bool {
        !self.own.contains_key(&(b, x)) && self.view.blocks[to] == x
    }

    /// Node `at` is block `b`: its body, its terminator, and each of its edges
    /// where it was or at the `return` it has of its own.
    fn is_block(&self, at: usize, b: usize) -> bool {
        match (self.cfg.term(b), self.view.cfg.term(at)) {
            (Term::Br(x), _) => self.same_body(at, b) && self.leaves_by(at, b, x),
            (Term::Cond(t, f), Term::Cond(to_t, to_f)) => {
                let arms = [(t, to_t), (f, to_f)];
                self.same_body_and_term(at, b) && arms.iter().all(|&(x, to)| self.enters(b, x, to))
            }
            (Term::Cond(t, f), _) => self.is_guarded(at, b, [t, f]),
            (Term::Ret, is) => is == Term::Ret && self.same_body_and_term(at, b),
        }
    }

    /// Block `b` may be missing only if nothing enters it any more.
    fn may_be_absent(&self, b: usize) -> bool {
        b != 0
            && self.cfg.term(b) == Term::Ret
            && super::cfg::bits(self.cfg.pred(b)).all(|p| self.own.contains_key(&(p, b)))
    }

    /// Block `b` stands at one node that is it, or is rightly missing.
    fn check_place(&self, b: usize) -> Result<(), CheckError> {
        let nodes = self.view.blocks.iter().enumerate();
        let places: Vec<usize> = nodes.filter(|&(_, x)| *x == b).map(|(i, _)| i).collect();
        match places.as_slice() {
            &[at] if self.is_block(at, b) => Ok(()),
            &[at] => err(Clause::Edge, format!("node {at} is not block {b}")),
            [] if self.may_be_absent(b) => Ok(()),
            [] => err(Clause::Own, format!("block {b} is missing from the view")),
            _ => err(Clause::Own, format!("block {b} stands at two nodes")),
        }
    }
}

/// Accept iff `view` is the original CFG with exactly the edges in `own`
/// replaced by a `return` where they leave: every block once with its body and
/// terminator, every edge realized once.
pub fn check_view(
    cfg: &Cfg,
    tables: &HostTables,
    own: &EdgeReturns,
    view: &View,
) -> Result<(), CheckError> {
    let n = view.blocks.len();
    let sizes = [
        view.cfg.n(),
        view.tables.bodies.len(),
        view.tables.terms.len(),
    ];
    if sizes != [n; 3] {
        return err(Clause::Prov, "the view's table does not cover every node");
    }
    if view.blocks[0] != 0 {
        return err(Clause::Edge, "the view does not start at block 0");
    }
    let compared = Comparison {
        view,
        cfg,
        tables,
        own,
    };
    (0..cfg.n()).try_for_each(|b| compared.check_place(b))
}
