//! The check of the view (ADR 0038, stage 1): the graph FCS plans over is the
//! original function's, but for the edges that leave by a `return` of their own
//! and the comparisons that became a `switch`.

use super::cfg::{Cfg, Term};
use super::check::{CheckError, Clause, err};
use super::check_dispatch::DispatchCheck;
use super::dispatch::{Original, Readers};
use super::view::{EdgeReturns, HostTables, HostTerm, View, ends_in_return};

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

impl Comparison<'_> {
    /// The edge `b -> x` is realized by the way out of node `at`: a `return`
    /// with the edge's own value, or the edge itself.
    fn leaves_by(&self, at: usize, b: usize, x: usize) -> bool {
        let view = self.view;
        match (self.own.get(&(b, x)), view.cfg.term(at)) {
            (Some(value), Term::Ret) => view.tables.terms[at].as_ref() == Some(value),
            (None, Term::Br(to)) => view.blocks.get(to) == Some(&x),
            _ => false,
        }
    }

    fn same_body(&self, at: usize, b: usize) -> bool {
        self.view.tables.bodies[at] == self.tables.bodies[b]
    }

    fn same_body_and_term(&self, at: usize, b: usize) -> bool {
        self.same_body(at, b) && self.view.tables.terms[at] == self.tables.terms[b]
    }

    /// The arm `b -> x` goes to node `to`: the node of block `x`, or one that is
    /// no block and states the `return` this very edge has of its own. That such
    /// a node is nothing but a `return`, and has no other way in,
    /// [`is_one_arms_return`] says.
    fn goes_to(&self, b: usize, x: usize, to: usize) -> bool {
        match self.own.get(&(b, x)) {
            Some(value) => {
                to >= self.view.blocks.len() && self.view.tables.terms[to].as_ref() == Some(value)
            }
            None => self.view.blocks.get(to) == Some(&x),
        }
    }

    /// Node `at` is block `b`: its body, its terminator, and each of its edges
    /// where it was or at the `return` it has of its own.
    fn is_block(&self, at: usize, b: usize) -> bool {
        match (self.cfg.term(b), self.view.cfg.term(at)) {
            (Term::Br(x), _) => self.same_body(at, b) && self.leaves_by(at, b, x),
            (Term::Cond(t, f), Term::Cond(to_t, to_f)) => {
                let arms = [(t, to_t), (f, to_f)];
                self.same_body_and_term(at, b) && arms.iter().all(|&(x, to)| self.goes_to(b, x, to))
            }
            (Term::Cond(..), _) => false,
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

    /// Node `at` is block `b`, a jump table the host does not have whole: a
    /// `switch` on the jump's target with one case per successor, under its
    /// address, and the host's statement for a jump elsewhere as `default`.
    fn check_open(&self, at: usize, b: usize, open: &HostTerm) -> Result<(), CheckError> {
        let HostTerm::Open {
            target,
            origin,
            cases,
            otherwise,
        } = open
        else {
            return err(Clause::Case, format!("block {b} has no open table"));
        };
        let view = self.view;
        let selector = HostTerm::Switch(target.clone(), *origin);
        if !self.same_body(at, b) || view.tables.terms[at].as_ref() != Some(&selector) {
            return err(
                Clause::Own,
                format!("node {at} has not the body or the target of block {b}"),
            );
        }
        let Some(table) = &view.tables.cases[at] else {
            return err(Clause::Case, format!("node {at} has no cases"));
        };
        if view.cfg.term(at) != Term::switch(table.targets()) {
            return err(
                Clause::Edge,
                format!("node {at} goes elsewhere than its cases"),
            );
        }
        let mut successors: Vec<usize> = cases.iter().map(|&(_, x)| x).collect();
        successors.sort_unstable();
        successors.dedup();
        if successors != self.cfg.succ(b) {
            return err(
                Clause::Edge,
                format!("block {b}: the cases miss a successor"),
            );
        }
        let is_case = |&(value, x): &(i64, usize)| {
            let listed = table.values.iter().find(|&&(v, _)| v == value);
            listed.is_some_and(|&(_, to)| self.goes_to(b, x, to))
        };
        if table.values.len() != cases.len() || !cases.iter().all(is_case) {
            return err(
                Clause::Case,
                format!("block {b}: not the cases of its table"),
            );
        }
        let leave = HostTerm::Leave((**otherwise).clone());
        let is_leave =
            |d: usize| d >= view.blocks.len() && view.tables.terms[d].as_ref() == Some(&leave);
        if !table.default.is_some_and(is_leave) || !ends_in_return(otherwise) {
            return err(
                Clause::Case,
                format!("block {b}: the default is not the jump elsewhere"),
            );
        }
        Ok(())
    }

    /// Block `b` may be missing only if nothing enters it any more: it is a
    /// `return` whose every way in has its own, or one of the comparisons that a
    /// `switch` stands for. The check of that `switch` follows every edge into
    /// it, so here it is enough that some block leads to it.
    ///
    /// An entry is never missing. A landing pad is entered from calls, which no
    /// edge says, so with one no comparison is missing either: what it computed
    /// may be read there.
    fn may_be_absent(&self, b: usize) -> bool {
        let mut into = self.cfg.pred(b).iter();
        let is_left_by_returns = |&p: &usize| self.own.contains_key(&(p, b));
        let is_entry = self.cfg.entries().contains(&b);
        match self.cfg.term(b) {
            _ if is_entry => false,
            Term::Ret => into.all(is_left_by_returns),
            Term::Cond(..) | Term::Switch(_) => {
                self.cfg.entries().len() == 1 && into.next().is_some_and(|&p| self.dispatches[p])
            }
            Term::Br(_) => false,
        }
    }

    /// Block `b` stands at one node that is it, or is rightly missing.
    fn check_place(&self, b: usize) -> Result<(), CheckError> {
        if self.places.is_repeated[b] {
            return err(Clause::Own, format!("block {b} stands at two nodes"));
        }
        let open =
            (self.tables.terms[b].as_ref()).filter(|term| matches!(term, HostTerm::Open { .. }));
        match (self.places.first[b], open) {
            (Some(at), Some(open)) => self.check_open(at, b, open),
            (Some(at), None) if matches!(self.view.cfg.term(at), Term::Switch(_)) => {
                self.check_dispatch(at, b)
            }
            (Some(at), None) if self.is_block(at, b) => Ok(()),
            (Some(at), None) => err(Clause::Edge, format!("node {at} is not block {b}")),
            (None, None) if self.may_be_absent(b) => Ok(()),
            (None, _) => err(Clause::Own, format!("block {b} is missing from the view")),
        }
    }
}

/// The blocks left out of the graph are blocks nothing runs: the checker walks
/// the host's successor lists, not the graph made from its terminators, and no
/// walk from an entry may arrive at one.
pub(super) fn check_left_out(
    succ: &[Vec<usize>],
    entries: &[usize],
    left_out: &[bool],
) -> Result<(), CheckError> {
    let mut seen = vec![false; succ.len()];
    let mut work = entries.to_vec();
    while let Some(b) = work.pop() {
        if seen.get(b) == Some(&false) {
            seen[b] = true;
            if left_out.get(b) == Some(&true) {
                return err(Clause::Own, format!("block {b} is left out but entered"));
            }
            work.extend(&succ[b]);
        }
    }
    Ok(())
}

/// Whether `node`, which is no block, is a `return` and nothing else, entered
/// by one arm of one decision. Which edge it stands for, and so what it has to
/// return, the check of the block that enters it says.
fn is_one_arms_return(view: &View, node: usize) -> bool {
    let is_only_a_return = view.cfg.term(node) == Term::Ret && view.tables.bodies[node].is_empty();
    let is_entered_once =
        matches!(view.cfg.pred(node), &[from] if view.cfg.term(from).is_decision());
    is_only_a_return && is_entered_once
}

/// Accept iff `view` is the original CFG with exactly the edges in `own`
/// replaced by a `return` where they leave, and comparisons of one value
/// replaced by the `switch` that sends every value the same way: every other
/// block once with its body and terminator, every edge realized once.
///
/// Both graphs may have cycles. The view is entered where the function is, at
/// the node of each entry in the same order.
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
    let entered = view.cfg.entries().iter().map(|&node| view.blocks.get(node));
    if !entered.eq(cfg.entries().iter().map(Some)) {
        return err(
            Clause::Edge,
            "the view is not entered where the function is",
        );
    }
    if view.blocks.first() != Some(&0) {
        return err(Clause::Edge, "the view does not start at block 0");
    }
    if !(view.blocks.len()..n).all(|node| is_one_arms_return(view, node)) {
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
