//! Locals the printed function reads before anything gives them a value.
//!
//! In C such a read is undefined behaviour, so whatever the machine does, the
//! text does not say it. The usual cause is a definition the decompiler lost:
//! a register write dropped at a join, a default a conditional move left
//! behind. The other tiers cannot report that as what it is. An evaluator
//! refuses the read, which leaves a run undecided, and the symbolic tier calls
//! the function unsupported.
//!
//! The check is a finding of its own, never a tier verdict: it runs no code,
//! compares nothing with the machine, and an empty result is not evidence of
//! equivalence. A source program can also read an indeterminate value itself,
//! so a finding says "this text has no defined meaning here", not "the machine
//! disagrees".
//!
//! It is a forward dataflow over the tree the pseudocode is printed from. Two
//! facts are kept per local: assigned on *every* path so far, and assigned on
//! *some* path so far. A read without the second has no definition at all; a
//! read with only the second misses one on some path of the control-flow
//! graph, which correlated conditions can make infeasible. The two are
//! reported apart for that reason.

use std::collections::{BTreeMap, HashMap};

use fission_midend_core::ir::{HirExpr, HirFunction, HirLValue, HirStmt, NirType};

/// How much of the control-flow graph reaches the read without a definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UndefinedReach {
    /// Some path reaches the read without a definition, another has one.
    SomePaths,
    /// No definition reaches the read on any path.
    EveryPath,
}

impl UndefinedReach {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SomePaths => "some_paths",
            Self::EveryPath => "every_path",
        }
    }
}

/// One local with at least one undefined read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndefinedRead {
    pub name: String,
    /// The worst reach over all of the local's reads.
    pub reach: UndefinedReach,
    /// The instruction behind the first read of that reach in text order,
    /// when its statement names one.
    pub address: Option<u64>,
}

/// Rounds over the body before giving up on the joins' fixed point. Every
/// round but the last changes a join, and one round settles all of them
/// except across nested back edges, so real functions need a handful.
const MAX_ROUNDS: usize = 256;

/// The undefined reads of `func`, by name. `None` when the joins did not
/// settle within the budget: no answer, not a clean one.
///
/// Out of scope, because the tree does not show every write to them: a local
/// whose address is taken, and an aggregate, whose name stands for its
/// storage. A name that is not a declared local (a global) is not judged.
pub fn undefined_reads(func: &HirFunction) -> Option<Vec<UndefinedRead>> {
    let ids: HashMap<&str, usize> = func
        .locals
        .iter()
        .filter(|local| !matches!(local.ty, NirType::Aggregate { .. }))
        .enumerate()
        .map(|(id, local)| (local.name.as_str(), id))
        .collect();
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let mut walk = Walk {
        ids,
        joins: HashMap::new(),
        next_loop: 0,
        exits: Vec::new(),
        changed: false,
        recording: false,
        addressed: Vec::new(),
        found: BTreeMap::new(),
        at: None,
    };
    for _ in 0..MAX_ROUNDS {
        walk.round(func);
        if !walk.changed {
            walk.recording = true;
            walk.round(func);
            let Walk {
                addressed, found, ..
            } = walk;
            return Some(
                found
                    .into_iter()
                    .filter(|(name, _)| !addressed.contains(name))
                    .map(|(name, (reach, address))| UndefinedRead {
                        name: name.to_string(),
                        reach,
                        address,
                    })
                    .collect(),
            );
        }
    }
    None
}

/// What has been assigned where a path stands.
#[derive(Clone, PartialEq, Eq)]
struct Assigned {
    every: Vec<u64>,
    some: Vec<u64>,
}

impl Assigned {
    fn new(locals: usize) -> Self {
        let words = vec![0; locals.div_ceil(64)];
        Self {
            every: words.clone(),
            some: words,
        }
    }

    fn insert(&mut self, id: usize) {
        self.every[id / 64] |= 1 << (id % 64);
        self.some[id / 64] |= 1 << (id % 64);
    }

    fn undefined(&self, id: usize) -> Option<UndefinedReach> {
        let has = |set: &[u64]| set[id / 64] >> (id % 64) & 1 == 1;
        match (has(&self.every), has(&self.some)) {
            (true, _) => None,
            (false, true) => Some(UndefinedReach::SomePaths),
            (false, false) => Some(UndefinedReach::EveryPath),
        }
    }

    fn join(&mut self, other: &Self) {
        for (word, theirs) in self.every.iter_mut().zip(&other.every) {
            *word &= theirs;
        }
        for (word, theirs) in self.some.iter_mut().zip(&other.some) {
            *word |= theirs;
        }
    }
}

/// `None`: no path gets here.
type State = Option<Assigned>;

fn join(into: &mut State, other: &State) {
    match (into.as_mut(), other) {
        (Some(mine), Some(theirs)) => mine.join(theirs),
        (None, Some(theirs)) => *into = Some(theirs.clone()),
        (_, None) => {}
    }
}

/// A point reached by a jump the walk may meet later in the text.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Join<'a> {
    Label(&'a str),
    /// A loop's back edge, by the loop's place in text order.
    Back(usize),
}

#[derive(Default)]
struct Exits {
    breaks: State,
    continues: State,
    is_loop: bool,
}

struct Walk<'a> {
    ids: HashMap<&'a str, usize>,
    /// What the jumps to each join carried, over all rounds so far.
    joins: HashMap<Join<'a>, State>,
    next_loop: usize,
    exits: Vec<Exits>,
    changed: bool,
    /// Set for the one round after the joins settled: before that a read may
    /// look undefined only because a jump to it has not been met yet.
    recording: bool,
    addressed: Vec<&'a str>,
    found: BTreeMap<&'a str, (UndefinedReach, Option<u64>)>,
    /// The instruction of the statement being walked.
    at: Option<u64>,
}

impl<'a> Walk<'a> {
    fn round(&mut self, func: &'a HirFunction) {
        self.next_loop = 0;
        self.changed = false;
        let mut state = Some(Assigned::new(self.ids.len()));
        for local in &func.locals {
            if let Some(init) = &local.initializer {
                self.read(init, &state);
                self.assign(&local.name, &mut state);
            }
        }
        self.stmts(&func.body, state);
    }

    fn assign(&self, name: &str, state: &mut State) {
        if let (Some(state), Some(&id)) = (state, self.ids.get(name)) {
            state.insert(id);
        }
    }

    fn jump(&mut self, to: Join<'a>, state: &State) {
        let slot = self.joins.entry(to).or_default();
        let before = slot.clone();
        join(slot, state);
        self.changed |= *slot != before;
    }

    fn arrive(&self, at: &Join<'a>, state: &mut State) {
        if let Some(jumps) = self.joins.get(at) {
            join(state, jumps);
        }
    }

    fn read(&mut self, expr: &'a HirExpr, state: &State) {
        match expr {
            HirExpr::Var(name) => self.read_name(name, state),
            HirExpr::AddressOfLocal(name) => {
                if self.recording {
                    self.addressed.push(name);
                }
            }
            HirExpr::AddressOfGlobal(_) | HirExpr::Const(..) => {}
            HirExpr::Cast { expr, .. }
            | HirExpr::Unary { expr, .. }
            | HirExpr::Load { ptr: expr, .. }
            | HirExpr::PtrOffset { base: expr, .. }
            | HirExpr::FieldAccess { base: expr, .. }
            | HirExpr::AggregateCopy { src: expr, .. } => self.read(expr, state),
            HirExpr::Binary { lhs, rhs, .. } => {
                self.read(lhs, state);
                self.read(rhs, state);
            }
            HirExpr::Index { base, index, .. } => {
                self.read(base, state);
                self.read(index, state);
            }
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.read(cond, state);
                self.read(then_expr, state);
                self.read(else_expr, state);
            }
            HirExpr::Call { args, .. } => {
                for arg in args {
                    self.read(arg, state);
                }
            }
        }
    }

    fn read_name(&mut self, name: &'a str, state: &State) {
        if !self.recording {
            return;
        }
        let (Some(state), Some(&id)) = (state, self.ids.get(name)) else {
            return;
        };
        if let Some(reach) = state.undefined(id) {
            let worst = self.found.entry(name).or_insert((reach, self.at));
            if reach > worst.0 {
                *worst = (reach, self.at);
            }
        }
    }

    fn stmts(&mut self, body: &'a [HirStmt], state: State) -> State {
        body.iter()
            .fold(state, |state, stmt| self.stmt(stmt, state))
    }

    /// Walk `stmt` from `state`; the state where control falls out of it.
    fn stmt(&mut self, stmt: &'a HirStmt, mut state: State) -> State {
        let origin = stmt.origin().address();
        self.at = origin;
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                self.read(rhs, &state);
                match lhs {
                    HirLValue::Var(name) => self.assign(name, &mut state),
                    HirLValue::Deref { ptr, .. } => self.read(ptr, &state),
                    HirLValue::Index { base, index, .. } => {
                        self.read(base, &state);
                        self.read(index, &state);
                    }
                    HirLValue::FieldAccess { base, .. } => self.read(base, &state),
                }
                state
            }
            HirStmt::Expr(expr, _) => {
                self.read(expr, &state);
                state
            }
            // `va_start(ap, last)` writes `ap`.
            HirStmt::VaStart { va_list, .. } => {
                match va_list {
                    HirExpr::Var(name) => self.assign(name, &mut state),
                    other => self.read(other, &state),
                }
                state
            }
            HirStmt::Block(body) => self.stmts(body, state),
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.read(cond, &state);
                let mut out = self.stmts(then_body, state.clone());
                let other = self.stmts(else_body, state);
                join(&mut out, &other);
                out
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.read(expr, &state);
                self.exits.push(Exits::default());
                // The printer ends every arm that can fall out with `break`;
                // an empty `default` is the path no case matched.
                let mut out = None;
                for body in cases.iter().map(|case| &case.body).chain([default]) {
                    let end = self.stmts(body, state.clone());
                    join(&mut out, &end);
                }
                let exits = self.exits.pop().unwrap_or_default();
                join(&mut out, &exits.breaks);
                out
            }
            HirStmt::While { cond, body, .. } => {
                self.repeat(state, Some(cond), None, body, true, origin)
            }
            HirStmt::DoWhile { body, cond, .. } => {
                self.repeat(state, Some(cond), None, body, false, origin)
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    state = self.stmt(init, state);
                }
                self.repeat(state, cond.as_ref(), update.as_deref(), body, true, origin)
            }
            HirStmt::Label(label) => {
                self.arrive(&Join::Label(label), &mut state);
                state
            }
            HirStmt::Goto(label) => {
                self.jump(Join::Label(label), &state);
                None
            }
            HirStmt::Return(value, _) => {
                if let Some(value) = value {
                    self.read(value, &state);
                }
                None
            }
            HirStmt::Break => {
                if let Some(exits) = self.exits.last_mut() {
                    join(&mut exits.breaks, &state);
                }
                None
            }
            HirStmt::Continue => {
                if let Some(exits) = self.exits.iter_mut().rev().find(|exits| exits.is_loop) {
                    join(&mut exits.continues, &state);
                }
                None
            }
        }
    }

    /// `test_first`: the condition is checked before the first iteration
    /// (`while`, `for`), not after it (`do`/`while`).
    fn repeat(
        &mut self,
        mut state: State,
        cond: Option<&'a HirExpr>,
        update: Option<&'a HirStmt>,
        body: &'a [HirStmt],
        test_first: bool,
        origin: Option<u64>,
    ) -> State {
        let back_edge = Join::Back(self.next_loop);
        self.next_loop += 1;
        self.arrive(&back_edge, &mut state);
        // Where the condition is tested, which is where the loop leaves by it.
        let mut tested = state.clone();
        if test_first && let Some(cond) = cond {
            self.at = origin;
            self.read(cond, &state);
        }
        self.exits.push(Exits {
            is_loop: true,
            ..Exits::default()
        });
        let mut end = self.stmts(body, state);
        let exits = self.exits.pop().unwrap_or_default();
        join(&mut end, &exits.continues);
        if let Some(update) = update {
            end = self.stmt(update, end);
        }
        if !test_first {
            if let Some(cond) = cond {
                self.at = origin;
                self.read(cond, &end);
            }
            tested = end.clone();
        }
        self.jump(back_edge, &end);
        // `while (1)` and `for (;;)` leave only through a `break`.
        let mut out = match cond {
            None => None,
            Some(HirExpr::Const(value, _)) if *value != 0 => None,
            Some(_) => tested,
        };
        join(&mut out, &exits.breaks);
        out
    }
}

#[cfg(test)]
mod tests;
