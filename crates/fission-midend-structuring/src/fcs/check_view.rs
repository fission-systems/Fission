//! The check of the view (ADR 0038, stage 1): the graph FCS plans over is the
//! original function's, but for the edges that leave by a `return` of their own,
//! the comparisons that became a `switch`, and short-circuit `&&` / `||` folds.

use std::collections::BTreeSet;

use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirUnaryOp};

use super::cfg::{Cfg, Term};
use super::check::{CheckError, Clause, err};
use super::check_dispatch::DispatchCheck;
use super::dispatch::{Original, Readers};
use super::short_circuit::{Dest, edge_dest, same_dest};
use super::view::{EdgeReturns, HostTables, HostTerm, View, can_leave_node, ends_in_return};

const MAX_EVAL_DEPTH: usize = 256;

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
    folded_roots: Vec<bool>,
    absorbed_by: Vec<Option<usize>>,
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

    fn dest_matches(&self, dest: Dest<'_>, to: usize) -> bool {
        match dest {
            Dest::Block(x) => self.view.blocks.get(to) == Some(&x),
            Dest::Own(leaf) => {
                to >= self.view.blocks.len() && self.view.tables.terms[to].as_ref() == Some(leaf)
            }
        }
    }

    fn eval_folded_expr<'a>(
        &'a self,
        expr: &PreHirExpr,
        root: usize,
        cur: usize,
        visited: &mut BTreeSet<usize>,
        depth: usize,
    ) -> Result<(Dest<'a>, Dest<'a>), CheckError> {
        if depth > MAX_EVAL_DEPTH {
            return err(Clause::Eval, "short-circuit condition exceeds depth limit");
        }
        let Term::Cond(ct, cf) = self.cfg.term(cur) else {
            return err(
                Clause::Eval,
                format!("short-circuit references non-Cond block {cur}"),
            );
        };
        let Some(HostTerm::Cond(orig_cond, _)) = &self.tables.terms[cur] else {
            return err(
                Clause::Eval,
                format!("block {cur} has no Cond host terminator"),
            );
        };
        let direct = expr == orig_cond;
        let negated_match = !direct
            && matches!(
                orig_cond,
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: inner,
                    ..
                } if **inner == *expr
            );
        if direct || negated_match {
            if cur != root {
                if self.cfg.entries().contains(&cur) {
                    return err(
                        Clause::Own,
                        format!("short-circuit absorbs entry block {cur}"),
                    );
                }
                if !self.tables.bodies[cur].is_empty() {
                    return err(
                        Clause::Own,
                        format!("short-circuit absorbs non-empty block {cur}"),
                    );
                }
                if !self.places.is_absent(cur) {
                    return err(
                        Clause::Own,
                        format!("absorbed block {cur} still stands in the view"),
                    );
                }
                if self.dispatches[cur] {
                    return err(
                        Clause::Own,
                        format!("short-circuit absorbs dispatched block {cur}"),
                    );
                }
            }
            if !visited.insert(cur) {
                return err(
                    Clause::Eval,
                    format!("short-circuit evaluates block {cur} more than once"),
                );
            }
            let t = edge_dest(self.own, cur, ct);
            let f = edge_dest(self.own, cur, cf);
            return Ok(if negated_match { (f, t) } else { (t, f) });
        }

        match expr {
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: inner,
                ..
            } => {
                let (t, f) = self.eval_folded_expr(inner, root, cur, visited, depth + 1)?;
                Ok((f, t))
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalAnd,
                lhs,
                rhs,
                ..
            } => {
                let (lt, lf) = self.eval_folded_expr(lhs, root, cur, visited, depth + 1)?;
                let Dest::Block(mid) = lt else {
                    return err(
                        Clause::Eval,
                        "short-circuit && left true arm is not a block",
                    );
                };
                let (rt, rf) = self.eval_folded_expr(rhs, root, mid, visited, depth + 1)?;
                if !same_dest(lf, rf) {
                    return err(
                        Clause::Edge,
                        format!("short-circuit && false arms disagree at block {mid}"),
                    );
                }
                Ok((rt, lf))
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalOr,
                lhs,
                rhs,
                ..
            } => {
                let (lt, lf) = self.eval_folded_expr(lhs, root, cur, visited, depth + 1)?;
                let Dest::Block(mid) = lf else {
                    return err(
                        Clause::Eval,
                        "short-circuit || left false arm is not a block",
                    );
                };
                let (rt, rf) = self.eval_folded_expr(rhs, root, mid, visited, depth + 1)?;
                if !same_dest(lt, rt) {
                    return err(
                        Clause::Edge,
                        format!("short-circuit || true arms disagree at block {mid}"),
                    );
                }
                Ok((lt, rf))
            }
            _ => err(
                Clause::Eval,
                format!("short-circuit condition at block {root} does not match block {cur}"),
            ),
        }
    }

    fn check_folded_cond(&mut self, at: usize, b: usize) -> Result<(), CheckError> {
        if !self.same_body(at, b) {
            return err(
                Clause::Own,
                format!("node {at} has not the body of block {b}"),
            );
        }
        let (Some(HostTerm::Cond(_, orig_origin)), Some(HostTerm::Cond(view_expr, view_origin))) =
            (&self.tables.terms[b], &self.view.tables.terms[at])
        else {
            return err(
                Clause::Edge,
                format!("node {at} has not a Cond terminator matching block {b}"),
            );
        };
        if view_origin != orig_origin {
            return err(
                Clause::Edge,
                format!("node {at} origin does not match block {b}"),
            );
        }
        let mut visited = BTreeSet::new();
        let (dest_t, dest_f) = self.eval_folded_expr(view_expr, b, b, &mut visited, 0)?;
        let absorbed: Vec<usize> = visited.iter().copied().filter(|&x| x != b).collect();
        if absorbed.is_empty() {
            return err(
                Clause::Edge,
                format!("folded condition at block {b} absorbed no blocks"),
            );
        }
        let Term::Cond(to_t, to_f) = self.view.cfg.term(at) else {
            return err(Clause::Edge, format!("node {at} is not a Cond"));
        };
        if !self.dest_matches(dest_t, to_t) || !self.dest_matches(dest_f, to_f) {
            return err(
                Clause::Edge,
                format!("folded condition at block {b} leads elsewhere than its targets"),
            );
        }
        for &x in &absorbed {
            if !self.cfg.pred(x).iter().all(|p| visited.contains(p)) {
                return err(
                    Clause::Edge,
                    format!("absorbed block {x} has a predecessor outside folded block {b}"),
                );
            }
            if let Some(other) = self.absorbed_by[x] {
                return err(
                    Clause::Own,
                    format!("block {x} absorbed by both {other} and {b}"),
                );
            }
            self.absorbed_by[x] = Some(b);
        }
        self.folded_roots[b] = true;
        Ok(())
    }

    fn verify_short_circuits(&mut self) -> Result<(), CheckError> {
        for b in 0..self.cfg.n() {
            let Some(at) = self.places.first[b] else {
                continue;
            };
            if self.places.is_repeated[b] {
                continue;
            }
            if !matches!(self.cfg.term(b), Term::Cond(..))
                || !matches!(self.view.cfg.term(at), Term::Cond(..))
                || self.is_block(at, b)
            {
                continue;
            }
            let is_logical = matches!(
                self.view.tables.terms[at],
                Some(HostTerm::Cond(
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr,
                        ..
                    },
                    _,
                ))
            );
            if is_logical {
                self.check_folded_cond(at, b)?;
            }
        }
        Ok(())
    }

    /// Block `b` may be missing only if nothing enters it any more: it is a
    /// `return` whose every way in has its own, one of the comparisons that a
    /// `switch` stands for, or a `Cond` absorbed into a short-circuit chain.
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
            Term::Cond(..) => {
                self.absorbed_by[b].is_some()
                    || (self.cfg.entries().len() == 1
                        && into.next().is_some_and(|&p| self.dispatches[p]))
            }
            Term::Switch(_) => {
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
            (Some(_), None) if self.folded_roots[b] => Ok(()),
            (Some(at), None) if self.is_block(at, b) => Ok(()),
            (Some(at), None) => err(Clause::Edge, format!("node {at} is not block {b}")),
            (None, None) if self.may_be_absent(b) => Ok(()),
            (None, _) => err(Clause::Own, format!("block {b} is missing from the view")),
        }
    }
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
        view.tables.can_leave.len(),
    ];
    if sizes != [n; 5] || view.blocks.len() > n {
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
    let can_leave = (0..n).map(|node| {
        view.cfg.term(node) == Term::Ret
            && can_leave_node(&view.tables.bodies[node], view.tables.terms[node].as_ref())
    });
    if !can_leave.eq(view.tables.can_leave.iter().copied()) {
        return err(
            Clause::Prov,
            "the view is wrong about which return may be copied by Leave",
        );
    }
    let places = Places::new(view, cfg.n());
    let mut compared = Comparison {
        from,
        view,
        cfg,
        tables,
        own,
        dispatches: dispatching(cfg, view, &places),
        places: &places,
        readers: &Readers::new(from),
        folded_roots: vec![false; cfg.n()],
        absorbed_by: vec![None; cfg.n()],
    };
    compared.verify_short_circuits()?;
    (0..cfg.n()).try_for_each(|b| compared.check_place(b))
}
