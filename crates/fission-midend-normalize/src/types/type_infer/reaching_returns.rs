//! Which assignments can reach each `return x` of a structured body.
//!
//! `defs` (the parent pass's definition map) keeps one entry per name, the
//! textually first assignment. A variable assigned twice with different types is
//! then typed by whichever assignment is written first, and reordering two `if`
//! arms changes it. Return-type recovery asks this module instead, for `return
//! x` only: the assignments to `x` that can reach that statement.
//!
//! The walk is forward over the structured tree: an assignment replaces what
//! reached before it on its path, an `if` joins its arms, a path that ends in
//! `return`, `break`, `continue` or `goto` does not reach the join, a loop body
//! and every `switch` case see every assignment the loop or the `switch` makes
//! (later iterations, fallthrough). It answers only when it can answer exactly
//! enough: no `goto`/label in the body, the variable's address never taken, and
//! an assignment on every path (no entry value). Otherwise the caller keeps its
//! old answer.
//!
//! A self-view `x = (T)x` re-reads the value already in `x` at another width
//! (on x86-64 and AArch64 the zero-extension a 32-bit register write implies).
//! The walk also records, for each such assignment, what reached `x` just
//! before it, so the caller can type the value the view carries.

use crate::prelude::*;
use crate::{HashMap, HashSet};

/// For one variable at one point: the right-hand sides that can reach it, and
/// whether its entry value can (some path assigns it nowhere).
#[derive(Clone)]
struct Reaching<'a> {
    rhs: Vec<&'a PreHirExpr>,
    entry: bool,
}

impl<'a> Reaching<'a> {
    const ENTRY: Reaching<'static> = Reaching {
        rhs: Vec::new(),
        entry: true,
    };

    /// The reaching right-hand sides, when every path assigns the variable.
    fn decided(self) -> Option<Vec<&'a PreHirExpr>> {
        (!self.entry && !self.rhs.is_empty()).then_some(self.rhs)
    }

    /// Add `rhs` unless this very assignment is already there.
    fn add(&mut self, rhs: &'a PreHirExpr) {
        if !self.rhs.iter().any(|seen| std::ptr::eq(*seen, rhs)) {
            self.rhs.push(rhs);
        }
    }
}

/// A variable absent from the map has its entry value only.
type State<'a> = HashMap<&'a str, Reaching<'a>>;

/// What the walk decided for one body.
#[derive(Default)]
pub(super) struct ReachingReturns<'a> {
    /// The variable a `return x` returns and the assignments to it that reach
    /// that statement, for each `return x` the walk could decide, keyed by the
    /// address of the returned `x` expression in `body` (what the return-type
    /// checks hold). A `return x` that is not here is undecided (the caller
    /// keeps its old answer).
    pub(super) returns: HashMap<*const PreHirExpr, (&'a str, Vec<&'a PreHirExpr>)>,
    /// For each self-view `x = (T)x`, keyed by the address of its `(T)x`
    /// right-hand side: the assignments to `x` that reach it. A view whose
    /// earlier value is undecided is not here.
    pub(super) views: HashMap<*const PreHirExpr, Vec<&'a PreHirExpr>>,
}

pub(super) fn assignments_reaching_returns(body: &[PreHirStmt]) -> ReachingReturns<'_> {
    let mut out = ReachingReturns::default();
    if has_goto_or_label(body) {
        return out;
    }
    let tracked = multiply_assigned_locals(body);
    if tracked.is_empty() {
        return out;
    }
    let mut walk = Walk {
        tracked: &tracked,
        returns: HashMap::default(),
        views: HashMap::default(),
    };
    walk.stmts(body, Some(State::default()));
    out.returns = walk
        .returns
        .into_iter()
        .filter_map(|(stmt, (name, reaching))| Some((stmt, (name, reaching.decided()?))))
        .collect();
    out.views = walk
        .views
        .into_iter()
        .filter_map(|(view, reaching)| Some((view, reaching.decided()?)))
        .collect();
    out
}

/// `rhs` is `(T)name`, a re-view of the value `name` already holds.
pub(super) fn is_self_view(name: &str, rhs: &PreHirExpr) -> bool {
    matches!(rhs, PreHirExpr::Cast { expr, .. } if matches!(expr.as_ref(), PreHirExpr::Var(source) if source == name))
}

/// Variables assigned at least twice whose address is never taken (a store
/// through a pointer could otherwise write them unseen).
fn multiply_assigned_locals(body: &[PreHirStmt]) -> HashSet<&str> {
    let mut counts: HashMap<&str, usize> = HashMap::default();
    count_assignments(body, &mut counts);
    let mut address_taken = HashSet::default();
    crate::global_opt::collect_address_taken_in_stmts(body, &mut address_taken);
    counts
        .into_iter()
        .filter(|(name, n)| *n >= 2 && !address_taken.contains(*name))
        .map(|(name, _)| name)
        .collect()
}

fn count_assignments<'a>(stmts: &'a [PreHirStmt], counts: &mut HashMap<&'a str, usize>) {
    for_each_assignment(stmts, &mut |name, _| *counts.entry(name).or_insert(0) += 1);
}

/// Every `name = rhs` in `stmts`, nested bodies and a `for`'s init/update
/// included.
fn for_each_assignment<'a>(stmts: &'a [PreHirStmt], f: &mut dyn FnMut(&'a str, &'a PreHirExpr)) {
    for stmt in stmts {
        for_each_assignment_stmt(stmt, f);
    }
}

fn for_each_assignment_stmt<'a>(stmt: &'a PreHirStmt, f: &mut dyn FnMut(&'a str, &'a PreHirExpr)) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => f(name, rhs),
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => for_each_assignment(body, f),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            for s in init.iter().chain(update.iter()) {
                for_each_assignment_stmt(s, f);
            }
            for_each_assignment(body, f);
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for_each_assignment(then_body, f);
            for_each_assignment(else_body, f);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for_each_assignment(&case.body, f);
            }
            for_each_assignment(default, f);
        }
        _ => {}
    }
}

fn has_goto_or_label(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Goto(_) | PreHirStmt::Label(_) => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => has_goto_or_label(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => has_goto_or_label(then_body) || has_goto_or_label(else_body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| has_goto_or_label(&case.body)) || has_goto_or_label(default)
        }
        _ => false,
    })
}

fn get<'a>(state: &State<'a>, name: &str) -> Reaching<'a> {
    state.get(name).cloned().unwrap_or(Reaching::ENTRY)
}

/// Merge what reaches two predecessors of one point. `None` is a path that
/// does not get there.
fn join<'a>(
    a: Option<State<'a>>,
    b: Option<State<'a>>,
    tracked: &HashSet<&'a str>,
) -> Option<State<'a>> {
    let (a, b) = match (a, b) {
        (None, other) | (other, None) => return other,
        (Some(a), Some(b)) => (a, b),
    };
    let merged = tracked
        .iter()
        .filter(|name| a.contains_key(**name) || b.contains_key(**name))
        .map(|&name| {
            let mut reaching = get(&a, name);
            let other = get(&b, name);
            reaching.entry |= other.entry;
            other.rhs.into_iter().for_each(|rhs| reaching.add(rhs));
            (name, reaching)
        })
        .collect();
    Some(merged)
}

/// Add every assignment `stmts` makes (to a tracked variable) to what may
/// reach: a loop's next iteration and a `switch` case's fallthrough see them.
fn with_assignments_of<'a>(
    mut state: State<'a>,
    stmts: &'a [PreHirStmt],
    tracked: &HashSet<&'a str>,
) -> State<'a> {
    for_each_assignment(stmts, &mut |name, rhs| {
        if tracked.contains(name) {
            state.entry(name).or_insert(Reaching::ENTRY).add(rhs);
        }
    });
    state
}

struct Walk<'a, 't> {
    tracked: &'t HashSet<&'a str>,
    returns: HashMap<*const PreHirExpr, (&'a str, Reaching<'a>)>,
    views: HashMap<*const PreHirExpr, Reaching<'a>>,
}

impl<'a> Walk<'a, '_> {
    fn stmts(
        &mut self,
        stmts: &'a [PreHirStmt],
        mut state: Option<State<'a>>,
    ) -> Option<State<'a>> {
        for stmt in stmts {
            state = self.stmt(stmt, state);
        }
        state
    }

    fn stmt(&mut self, stmt: &'a PreHirStmt, state: Option<State<'a>>) -> Option<State<'a>> {
        // Unreachable code reaches nothing; its returns stay undecided.
        let state = state?;
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if self.tracked.contains(name.as_str()) => Some(self.assign(name, rhs, state)),
            PreHirStmt::Return(Some(returned @ PreHirExpr::Var(name)), _) => {
                if self.tracked.contains(name.as_str()) {
                    self.returns.insert(
                        returned as *const PreHirExpr,
                        (name.as_str(), get(&state, name)),
                    );
                }
                None
            }
            PreHirStmt::Return(..)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => None,
            PreHirStmt::Block(body) => self.stmts(body, Some(state)),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let then_exit = self.stmts(then_body, Some(state.clone()));
                let else_exit = self.stmts(else_body, Some(state));
                join(then_exit, else_exit, self.tracked)
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                self.loop_body(body, state)
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                let state = match init {
                    Some(init) => self.stmt(init, Some(state))?,
                    None => state,
                };
                let state = match update {
                    Some(update) => with_assignments_of(
                        state,
                        std::slice::from_ref(update.as_ref()),
                        self.tracked,
                    ),
                    None => state,
                };
                self.loop_body(body, state)
            }
            PreHirStmt::Switch { cases, default, .. } => {
                let bodies: Vec<&'a [PreHirStmt]> = cases
                    .iter()
                    .map(|case| &case.body[..])
                    .chain(std::iter::once(&default[..]))
                    .collect();
                self.switch(&bodies, state)
            }
            _ => Some(state),
        }
    }

    /// `name = rhs` replaces what reached `name` on this path.
    fn assign(&mut self, name: &'a str, rhs: &'a PreHirExpr, mut state: State<'a>) -> State<'a> {
        if is_self_view(name, rhs) {
            // A loop body is walked once, from a state that already holds the
            // later iterations' assignments, so one visit sees everything that
            // can reach the view.
            self.views
                .insert(rhs as *const PreHirExpr, get(&state, name));
        }
        state.insert(
            name,
            Reaching {
                rhs: vec![rhs],
                entry: false,
            },
        );
        state
    }

    /// Every case (the default last) is entered with what reaches the
    /// `switch` plus every assignment any case makes (fallthrough); the exit
    /// joins the entry (no case taken) and every case's exit.
    fn switch(&mut self, bodies: &[&'a [PreHirStmt]], state: State<'a>) -> Option<State<'a>> {
        let entry = bodies.iter().fold(state, |entry, body| {
            with_assignments_of(entry, body, self.tracked)
        });
        let mut exit = Some(entry.clone());
        for body in bodies {
            let case_exit = self.stmts(body, Some(entry.clone()));
            exit = join(exit, case_exit, self.tracked);
        }
        exit
    }

    /// A loop body sees what reaches the loop plus every assignment the body
    /// makes (an earlier iteration's); after the loop, both may reach.
    fn loop_body(&mut self, body: &'a [PreHirStmt], state: State<'a>) -> Option<State<'a>> {
        let entry = with_assignments_of(state, body, self.tracked);
        let exit = self.stmts(body, Some(entry.clone()));
        join(Some(entry), exit, self.tracked)
    }
}

#[cfg(test)]
mod tests {
    use super::assignments_reaching_returns;
    use crate::prelude::*;

    fn u8_load() -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Var("p".into())),
            ty: NirType::Int {
                bits: 8,
                signed: false,
            },
        }
    }

    fn u64_call() -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: "f".into(),
            args: vec![],
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        }
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: Default::default(),
        }
    }

    fn ret(name: &str) -> PreHirStmt {
        PreHirStmt::Return(Some(PreHirExpr::Var(name.into())), Default::default())
    }

    fn if_(then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            cond: PreHirExpr::Var("c".into()),
            then_body: then_body.into(),
            else_body: else_body.into(),
            origin: Default::default(),
        }
    }

    /// The returned expression of a `return` statement.
    fn returned(stmt: &PreHirStmt) -> *const PreHirExpr {
        let PreHirStmt::Return(Some(expr), _) = stmt else {
            panic!("not a value return")
        };
        expr as *const PreHirExpr
    }

    /// The right-hand sides reaching the last top-level statement, a `return`.
    fn reaching_last(body: &[PreHirStmt]) -> Option<Vec<PreHirExpr>> {
        let last = returned(body.last().unwrap());
        assignments_reaching_returns(body)
            .returns
            .get(&last)
            .map(|(_, rhss)| rhss.iter().map(|rhs| (*rhs).clone()).collect())
    }

    #[test]
    fn an_assignment_on_a_path_that_returned_does_not_reach_a_later_return() {
        // if (c) { x = f(); return x; }  x = *p;  return x;
        let body = vec![
            if_(vec![assign("x", u64_call()), ret("x")], vec![]),
            assign("x", u8_load()),
            ret("x"),
        ];
        assert_eq!(reaching_last(&body), Some(vec![u8_load()]));
    }

    #[test]
    fn both_arms_of_a_join_reach() {
        // if (c) x = f(); else x = *p;  return x;
        let body = vec![
            if_(vec![assign("x", u64_call())], vec![assign("x", u8_load())]),
            ret("x"),
        ];
        assert_eq!(reaching_last(&body), Some(vec![u64_call(), u8_load()]));
    }

    #[test]
    fn an_entry_value_on_some_path_leaves_the_return_undecided() {
        // if (c) { x = f(); x = *p; }  return x;   (x unassigned when !c)
        let body = vec![
            if_(
                vec![assign("x", u64_call()), assign("x", u8_load())],
                vec![],
            ),
            ret("x"),
        ];
        assert_eq!(reaching_last(&body), None);
    }

    #[test]
    fn a_loop_body_sees_its_own_later_assignment() {
        // x = f(); while (c) { if (c) return x; x = *p; } return x;
        let body = vec![
            assign("x", u64_call()),
            PreHirStmt::While {
                cond: PreHirExpr::Var("c".into()),
                body: vec![if_(vec![ret("x")], vec![]), assign("x", u8_load())].into(),
                origin: Default::default(),
            },
            ret("x"),
        ];
        assert_eq!(reaching_last(&body), Some(vec![u64_call(), u8_load()]));
        let PreHirStmt::While {
            body: loop_body, ..
        } = &body[1]
        else {
            unreachable!()
        };
        let PreHirStmt::If { then_body, .. } = &loop_body[0] else {
            unreachable!()
        };
        let inner = returned(&then_body[0]);
        let reaching = assignments_reaching_returns(&body).returns;
        assert_eq!(
            reaching[&inner].1.len(),
            2,
            "the next iteration's x = *p reaches"
        );
    }

    #[test]
    fn a_self_view_records_what_reached_the_variable_before_it() {
        // if (c) x = f(); else x = *p;  x = (ulong)x;  return x;
        let view = PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
            expr: Box::new(PreHirExpr::Var("x".into())),
        };
        let body = vec![
            if_(vec![assign("x", u64_call())], vec![assign("x", u8_load())]),
            assign("x", view.clone()),
            ret("x"),
        ];
        assert_eq!(reaching_last(&body), Some(vec![view]));
        let PreHirStmt::Assign { rhs, .. } = &body[1] else {
            unreachable!()
        };
        let views = assignments_reaching_returns(&body).views;
        let earlier: Vec<PreHirExpr> = views[&(rhs as *const PreHirExpr)]
            .iter()
            .map(|rhs| (*rhs).clone())
            .collect();
        assert_eq!(earlier, vec![u64_call(), u8_load()]);
    }

    #[test]
    fn a_goto_anywhere_leaves_every_return_undecided() {
        let body = vec![
            if_(vec![assign("x", u64_call()), ret("x")], vec![]),
            PreHirStmt::Label("L".into()),
            assign("x", u8_load()),
            ret("x"),
        ];
        assert!(assignments_reaching_returns(&body).returns.is_empty());
    }

    #[test]
    fn a_variable_whose_address_is_taken_is_not_tracked() {
        let body = vec![
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "g".into(),
                    args: vec![PreHirExpr::AddressOfLocal("x".into())],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            if_(vec![assign("x", u64_call()), ret("x")], vec![]),
            assign("x", u8_load()),
            ret("x"),
        ];
        assert!(assignments_reaching_returns(&body).returns.is_empty());
    }
}
