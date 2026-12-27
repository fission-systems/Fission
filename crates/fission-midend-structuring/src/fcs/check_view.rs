//! The check of the view (ADR 0038, stage 1): the graph FCS plans over is the
//! original function's, but for the edges that leave by a `return` of their own
//! and the comparisons that became a `switch`.

use super::cfg::{Cfg, Term};
use super::check::{CheckError, Clause, err};
use super::check_dispatch::DispatchCheck;
use super::dispatch::{Original, Readers};
use super::view::{EdgeReturns, HostTables, HostTerm, View};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, negate_expr};

/// Where each block of the function stands in the view.
pub(super) struct Places {
    /// The first node that is the block.
    first: Vec<Option<usize>>,
    /// Whether a further node is.
    is_repeated: Vec<bool>,
}

impl Places {
    fn new(view: &View, n: usize) -> Places {
        let mut first = vec![None; n];
        let mut is_repeated = vec![false; n];
        for (node, &b) in view.blocks.iter().enumerate() {
            match first.get_mut(b) {
                Some(place @ None) => *place = Some(node),
                Some(Some(_)) => is_repeated[b] = true,
                // No block of the function has an edge to it.
                None => {}
            }
        }
        Places { first, is_repeated }
    }

    pub(super) fn is_absent(&self, b: usize) -> bool {
        self.first[b].is_none()
    }
}

/// The blocks that end in a `switch` in the view, and those folded into one:
/// the missing decisions that such a block leads to. Each is followed once, so
/// this ends on a cycle too.
fn dispatching(cfg: &Cfg, view: &View, places: &Places) -> Vec<bool> {
    let ends_in_a_switch = |&b: &usize| {
        let node = places.first[b];
        node.is_some_and(|at| matches!(view.cfg.term(at), Term::Switch(_)))
    };
    let is_folded = |&b: &usize| places.is_absent(b) && cfg.term(b).is_decision();
    let mut work: Vec<usize> = (0..cfg.n()).filter(ends_in_a_switch).collect();
    let mut found = vec![false; cfg.n()];
    while let Some(b) = work.pop() {
        if !std::mem::replace(&mut found[b], true) {
            work.extend(cfg.succ(b).iter().copied().filter(is_folded));
        }
    }
    found
}

/// A view next to the original function, as [`check_view`] compares them.
struct Comparison<'a> {
    from: Original<'a>,
    view: &'a View,
    cfg: &'a Cfg,
    tables: &'a HostTables,
    own: &'a EdgeReturns,
    places: &'a Places,
    readers: &'a Readers<'a>,
    dispatches: Vec<bool>,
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
            // A dispatch, checked by itself.
            (Term::Switch(_), _) => false,
        }
    }

    /// Node `at` is block `b` ending in a `switch`.
    fn check_dispatch(&self, at: usize, b: usize) -> Result<(), CheckError> {
        if !self.same_body(at, b) {
            return err(
                Clause::Own,
                format!("node {at} has not the body of block {b}"),
            );
        }
        let dispatch = DispatchCheck {
            from: self.from,
            view: self.view,
            places: self.places,
            readers: self.readers,
            root: b,
            at,
        };
        (dispatch.run()).or_else(|why| err(Clause::Case, format!("block {b}: {why}")))
    }

    /// Block `b` may be missing only if nothing enters it any more: it is a
    /// `return` whose every way in has its own, or one of the comparisons that a
    /// `switch` stands for. The check of that `switch` follows every edge into
    /// it, so here it is enough that some block leads to it.
    fn may_be_absent(&self, b: usize) -> bool {
        let mut into = self.cfg.pred(b).iter();
        let is_left_by_returns = |&p: &usize| self.own.contains_key(&(p, b));
        match self.cfg.term(b) {
            Term::Ret => b != 0 && into.all(is_left_by_returns),
            Term::Cond(..) | Term::Switch(_) => into.next().is_some_and(|&p| self.dispatches[p]),
            Term::Br(_) => false,
        }
    }

    /// Block `b` stands at one node that is it, or is rightly missing.
    fn check_place(&self, b: usize) -> Result<(), CheckError> {
        if self.places.is_repeated[b] {
            return err(Clause::Own, format!("block {b} stands at two nodes"));
        }
        match self.places.first[b] {
            Some(at) if matches!(self.view.cfg.term(at), Term::Switch(_)) => {
                self.check_dispatch(at, b)
            }
            Some(at) if self.is_block(at, b) => Ok(()),
            Some(at) => err(Clause::Edge, format!("node {at} is not block {b}")),
            None if self.may_be_absent(b) => Ok(()),
            None => err(Clause::Own, format!("block {b} is missing from the view")),
        }
    }
}

/// Accept iff `view` is the original CFG with exactly the edges in `own`
/// replaced by a `return` where they leave, and comparisons of one value
/// replaced by the `switch` that sends every value the same way: every other
/// block once with its body and terminator, every edge realized once.
///
/// Both graphs may have cycles. Both are entered at block 0 only: what enters
/// one elsewhere is not compared, so it is refused.
pub fn check_view(from: Original, view: &View) -> Result<(), CheckError> {
    let Original {
        cfg, tables, own, ..
    } = from;
    let n = view.cfg.n();
    let sizes = [
        view.tables.bodies.len(),
        view.tables.terms.len(),
        view.tables.cases.len(),
        view.tables.empty.len(),
    ];
    if sizes != [n; 4] || view.blocks.len() > n {
        return err(Clause::Prov, "the view's table does not cover every node");
    }
    // `check` takes the table's word for it.
    let bodies = view.tables.bodies.iter().map(Vec::is_empty);
    if !bodies.eq(view.tables.empty.iter().copied()) {
        return err(Clause::Prov, "the view is wrong about which body is empty");
    }
    if cfg.entries() != [0] || view.cfg.entries() != [0] {
        return err(Clause::Edge, "a graph is entered at a further block");
    }
    if view.blocks.first() != Some(&0) {
        return err(Clause::Edge, "the view does not start at block 0");
    }
    // A node that is no block is one arm's `return`; which one, the check of
    // the `switch` says, so it may be entered from nowhere else.
    let entered_by_a_switch = |node: usize| {
        let mut into = view.cfg.pred(node).iter();
        into.all(|&p| matches!(view.cfg.term(p), Term::Switch(_)))
    };
    if !(view.blocks.len()..n).all(entered_by_a_switch) {
        return err(Clause::Own, "a node stands for no block");
    }
    let places = Places::new(view, cfg.n());
    let compared = Comparison {
        from,
        view,
        cfg,
        tables,
        own,
        dispatches: dispatching(cfg, view, &places),
        places: &places,
        readers: &Readers::new(from),
    };
    (0..cfg.n()).try_for_each(|b| compared.check_place(b))
}
