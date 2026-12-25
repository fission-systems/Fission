//! Which names joined by copies may not share one variable.
//!
//! Renaming `a` and `b` to one name is right only if no read of either finds
//! the other's value there. That is a property of the whole body, not of the
//! copy that suggested the merge: in
//!
//! ```text
//! b = f();
//! if (!b) { a = "message"; report(a); return b; }
//! a = b;
//! ```
//!
//! the copy comes last and the harm is done before it. The analysis runs forward
//! over the structured body, once per way control can reach a statement, and
//! records for every pair whether the second name was given a different value
//! since the first one was set. A read in that state is an interference.
//!
//! Every pair within one copy-connected group is judged, because a merge renames
//! whole groups: `a = b; c = b;` puts `a` and `c` into one variable although no
//! copy joins them.
//!
//! A copy between two widths cuts or extends the value, so it does not leave the
//! two names equal.
//!
//! A temporary holds no value until something assigns it, so before that it cannot
//! be overwritten either. Every other name, a register of any processor or a
//! stack slot, may hold one: the caller's. A declaration with a value assigns it
//! before the body runs.

use super::copy_aliases::sorted_var_pair;
use super::merge_eligibility::is_numbered_temporary_name;
use super::merge_types::{Width, declared_widths, same_width};
use crate::prelude::*;
use crate::{HashMap, HashSet};
use fission_midend_core::SWITCH_FALLTHROUGH_SENTINEL;

/// Rounds over one body. A chain of `n` backward `goto`s needs `n + 1`; the
/// longest walk over 13,166 measured functions settled after 33.
const MAX_WALKS: usize = 64;

/// A square bit relation over the names of one group.
#[derive(Clone, PartialEq, Eq)]
struct Relation {
    words: usize,
    rows: Vec<u64>,
}

impl Relation {
    fn new(n: usize) -> Self {
        let words = n.div_ceil(64);
        Self {
            words,
            rows: vec![0; n * words],
        }
    }

    fn has(&self, row: usize, col: usize) -> bool {
        self.rows[row * self.words + col / 64] >> (col % 64) & 1 == 1
    }

    fn set(&mut self, row: usize, col: usize, value: bool) {
        let bit = 1u64 << (col % 64);
        let word = &mut self.rows[row * self.words + col / 64];
        *word = if value { *word | bit } else { *word & !bit };
    }

    fn row(&self, row: usize) -> impl Iterator<Item = usize> + '_ {
        let words = &self.rows[row * self.words..][..self.words];
        words.iter().enumerate().flat_map(|(i, &word)| {
            (0..64)
                .filter(move |bit| word >> bit & 1 == 1)
                .map(move |bit| i * 64 + bit)
        })
    }
}

/// What is known about one group where control stands.
#[derive(Clone, PartialEq, Eq)]
struct GroupState {
    /// `(x, y)`: on some way here `y` was given a value other than `x`'s since
    /// `x` was set, so one variable for both would no longer hold `x`.
    overwritten: Relation,
    /// `(x, y)`: on every way here the two hold the same value.
    equal: Relation,
    /// `x` holds a value on some way here.
    holds: Vec<bool>,
}

impl GroupState {
    fn entry(holds: Vec<bool>) -> Self {
        let n = holds.len();
        let mut equal = Relation::new(n);
        (0..n).for_each(|x| equal.set(x, x, true));
        Self {
            overwritten: Relation::new(n),
            equal,
            holds,
        }
    }

    /// `v` receives the value `source` holds, or one nothing else is known to
    /// hold.
    fn write(&mut self, v: usize, source: Option<usize>) {
        if source == Some(v) {
            return;
        }
        let n = self.holds.len();
        self.holds[v] = source.is_none_or(|w| self.holds[w]);
        for x in (0..n).filter(|&x| x != v) {
            let same = source.is_some_and(|w| self.equal.has(x, w));
            if !same && self.holds[x] {
                self.overwritten.set(x, v, true);
            }
            self.overwritten.set(v, x, false);
            self.equal.set(x, v, same);
            self.equal.set(v, x, same);
        }
    }

    fn join(&mut self, other: &Self) {
        for (a, b) in self
            .overwritten
            .rows
            .iter_mut()
            .zip(&other.overwritten.rows)
        {
            *a |= b;
        }
        for (a, b) in self.equal.rows.iter_mut().zip(&other.equal.rows) {
            *a &= b;
        }
        for (a, b) in self.holds.iter_mut().zip(&other.holds) {
            *a |= b;
        }
    }
}

/// The state of every group, or nothing where control does not arrive.
type State = Option<Vec<GroupState>>;

fn join(into: &mut State, from: &State) {
    match (into.as_mut(), from) {
        (Some(into), Some(from)) => into.iter_mut().zip(from).for_each(|(a, b)| a.join(b)),
        (None, Some(from)) => *into = Some(from.clone()),
        (_, None) => {}
    }
}

/// Where `break` and `continue` lead: the states that take each.
#[derive(Default)]
struct Exits {
    breaks: State,
    continues: State,
}

/// A loop: `before` is tested on the way in and `after` at the end of the body.
/// One with neither ends by `break`.
struct Loop<'a> {
    before: Option<&'a PreHirExpr>,
    after: Option<&'a PreHirExpr>,
    body: &'a [PreHirStmt],
    update: Option<&'a PreHirStmt>,
}

impl<'a> Loop<'a> {
    /// What `stmt` repeats; the `init` of a `for` is not part of it.
    fn of(stmt: &'a PreHirStmt) -> Option<Self> {
        let (before, after, body, update) = match stmt {
            PreHirStmt::While { cond, body, .. } => (Some(cond), None, body, None),
            PreHirStmt::DoWhile { body, cond, .. } => (None, Some(cond), body, None),
            PreHirStmt::For {
                cond, update, body, ..
            } => (cond.as_ref(), None, body, update.as_deref()),
            _ => return None,
        };
        Some(Self {
            before,
            after,
            body,
            update,
        })
    }
}

struct Interference<'a> {
    /// Group and position within it, by name.
    place: HashMap<&'a str, (usize, usize)>,
    groups: Vec<Vec<&'a str>>,
    widths: HashMap<&'a str, Width>,
    labels: HashMap<&'a str, State>,
    exits: Vec<Exits>,
    /// Per loop statement, the state it was last entered with and the head
    /// state that reached.
    heads: HashMap<usize, (State, State)>,
    found: HashSet<(String, String)>,
}

impl<'a> Interference<'a> {
    fn read(&mut self, name: &str, state: &State) {
        let (Some(&(g, x)), Some(state)) = (self.place.get(name), state) else {
            return;
        };
        for y in state[g].overwritten.row(x) {
            let other = self.groups[g][y];
            self.found.insert(sorted_var_pair(name, other));
        }
    }

    fn read_expr(&mut self, expr: &PreHirExpr, state: &State) {
        let mut names = HashSet::default();
        super::variable_reads::collect_vars_in_expr(expr, &mut names);
        for name in names {
            self.read(&name, state);
        }
    }

    fn assign(&mut self, lhs: &PreHirLValue, rhs: &PreHirExpr, state: &mut State) {
        match lhs {
            PreHirLValue::Var(_) => {}
            PreHirLValue::Deref { ptr, .. } => self.read_expr(ptr, state),
            PreHirLValue::Index { base, index, .. } => {
                self.read_expr(base, state);
                self.read_expr(index, state);
            }
            PreHirLValue::FieldAccess { base, .. } => self.read_expr(base, state),
        }
        self.read_expr(rhs, state);
        let PreHirLValue::Var(name) = lhs else {
            return;
        };
        let (Some(&(g, v)), Some(state)) = (self.place.get(name.as_str()), state) else {
            return;
        };
        let source = match rhs {
            PreHirExpr::Var(source) if same_width(&self.widths, name, source) => {
                self.place.get(source.as_str())
            }
            _ => None,
        };
        let source = source.filter(|(group, _)| *group == g).map(|(_, w)| *w);
        state[g].write(v, source);
    }

    fn list(&mut self, stmts: &'a [PreHirStmt], mut state: State) -> State {
        for stmt in stmts {
            state = self.stmt(stmt, state);
        }
        state
    }

    fn stmt(&mut self, stmt: &'a PreHirStmt, mut state: State) -> State {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => self.assign(lhs, rhs, &mut state),
            PreHirStmt::VaStart { va_list, .. } | PreHirStmt::Expr(va_list, _) => {
                self.read_expr(va_list, &state)
            }
            PreHirStmt::Return(value, _) => {
                if let Some(value) = value {
                    self.read_expr(value, &state);
                }
                return None;
            }
            PreHirStmt::Block(body) => return self.list(body, state),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.read_expr(cond, &state);
                let mut out = self.list(then_body, state.clone());
                join(&mut out, &self.list(else_body, state));
                return out;
            }
            PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. } => {
                if let PreHirStmt::For {
                    init: Some(init), ..
                } = stmt
                {
                    state = self.stmt(init, state);
                }
                return match Loop::of(stmt) {
                    Some(parts) => self.repeat(std::ptr::from_ref(stmt) as usize, state, parts),
                    None => state,
                };
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.read_expr(expr, &state);
                return self.switch(state, cases, default);
            }
            PreHirStmt::Label(label) => {
                if let Some(arriving) = self.labels.get(label.as_str()) {
                    join(&mut state, arriving);
                }
            }
            // Runs into the next case, as leaving the case without it may.
            PreHirStmt::Goto(label) if label == SWITCH_FALLTHROUGH_SENTINEL => {}
            PreHirStmt::Goto(label) => {
                join(self.labels.entry(label).or_default(), &state);
                return None;
            }
            PreHirStmt::Break => return self.exit(|exits| &mut exits.breaks, &state),
            PreHirStmt::Continue => return self.exit(|exits| &mut exits.continues, &state),
        }
        state
    }

    /// `state` leaves by `way` out of the innermost loop or switch; nothing
    /// goes on from here.
    fn exit(&mut self, way: fn(&mut Exits) -> &mut State, state: &State) -> State {
        if let Some(exits) = self.exits.last_mut() {
            join(way(exits), state);
        }
        None
    }

    /// Where a loop entered with `entry` starts going round: there, or also at
    /// the head an earlier visit that brought no more had reached.
    fn head_from(&self, key: usize, entry: &State) -> State {
        let mut head = entry.clone();
        if let Some((was, reached)) = self.heads.get(&key) {
            let mut both = entry.clone();
            join(&mut both, was);
            if both == *entry {
                join(&mut head, reached);
            }
        }
        head
    }

    /// One pass from `head`: what leaves the loop, and what comes back round.
    fn round(&mut self, head: &State, parts: &Loop<'a>) -> (State, State) {
        if let Some(cond) = parts.before {
            self.read_expr(cond, head);
        }
        let mut out = parts.before.and(head.clone());
        self.exits.push(Exits::default());
        let mut end = self.list(parts.body, head.clone());
        let exits = self.exits.pop().unwrap_or_default();
        join(&mut end, &exits.continues);
        join(&mut out, &exits.breaks);
        if let Some(update) = parts.update {
            end = self.stmt(update, end);
        }
        if let Some(cond) = parts.after {
            self.read_expr(cond, &end);
            join(&mut out, &end);
        }
        (out, end)
    }

    /// Goes round until that adds nothing. An enclosing loop or a `goto` comes
    /// here again with at least what it brought before, and then the head it
    /// reached is where to start: without that each level of nesting doubles
    /// the work.
    fn repeat(&mut self, key: usize, entry: State, parts: Loop<'a>) -> State {
        let mut head = self.head_from(key, &entry);
        loop {
            let (out, end) = self.round(&head, &parts);
            let mut again = head.clone();
            join(&mut again, &end);
            if again == head {
                self.heads.insert(key, (entry, head));
                return out;
            }
            head = again;
        }
    }

    /// Every case is taken to be reachable from the test and from the end of
    /// the case above it.
    fn switch(
        &mut self,
        state: State,
        cases: &'a [PreHirSwitchCase],
        default: &'a [PreHirStmt],
    ) -> State {
        let mut out = state.clone();
        let mut above = None;
        // A `continue` in a case belongs to the loop around the switch.
        self.exits.push(Exits::default());
        for body in cases
            .iter()
            .map(|case| case.body.as_slice())
            .chain([default])
        {
            join(&mut above, &state);
            above = self.list(body, above);
            join(&mut out, &above);
        }
        let exits = self.exits.pop().unwrap_or_default();
        join(&mut out, &exits.breaks);
        if let Some(around) = self.exits.last_mut() {
            join(&mut around.continues, &exits.continues);
        }
        out
    }
}

/// The groups of names that copies connect, each sorted.
fn copy_groups<'a>(copies: &'a HashSet<(String, String)>) -> Vec<Vec<&'a str>> {
    let mut neighbours: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (a, b) in copies.iter().filter(|(a, b)| a != b) {
        neighbours.entry(a).or_default().push(b);
        neighbours.entry(b).or_default().push(a);
    }
    let mut seen = HashSet::default();
    let mut groups = Vec::new();
    for &start in neighbours.keys() {
        let mut group = Vec::new();
        let mut open = vec![start];
        while let Some(name) = open.pop() {
            if seen.insert(name) {
                group.push(name);
                open.extend(&neighbours[name]);
            }
        }
        if !group.is_empty() {
            group.sort_unstable();
            groups.push(group);
        }
    }
    groups
}

/// The names among `locals` that hold nothing until they are assigned.
fn empty_at_entry(locals: &[PreHirBinding]) -> HashSet<&str> {
    let is_temporary = |local: &&PreHirBinding| {
        matches!(
            local.origin,
            Some(NirBindingOrigin::Temp | NirBindingOrigin::TempPreserved)
        ) && is_numbered_temporary_name(&local.name)
    };
    (locals.iter())
        .filter(is_temporary)
        .map(|local| local.name.as_str())
        .collect()
}

impl<'a> Interference<'a> {
    fn over(groups: Vec<Vec<&'a str>>, widths: HashMap<&'a str, Width>) -> Self {
        let mut place = HashMap::default();
        for (g, group) in groups.iter().enumerate() {
            place.extend(group.iter().enumerate().map(|(i, &name)| (name, (g, i))));
        }
        Self {
            place,
            groups,
            widths,
            labels: HashMap::default(),
            exits: Vec::new(),
            heads: HashMap::default(),
            found: HashSet::default(),
        }
    }

    /// The state the body starts in: what arrives holding a value, then what
    /// the declarations write.
    fn entry(&mut self, locals: &[PreHirBinding]) -> State {
        let empty = empty_at_entry(locals);
        let holds = |name: &&str| !empty.contains(*name);
        let groups = self.groups.iter();
        let mut entry = Some(
            groups
                .map(|group| GroupState::entry(group.iter().map(holds).collect()))
                .collect(),
        );
        for local in locals {
            if let Some(value) = &local.initializer {
                let declared = PreHirLValue::Var(local.name.clone());
                self.assign(&declared, value, &mut entry);
            }
        }
        entry
    }

    /// Walks the body until the labels settle: a `goto` back to one already
    /// passed needs another round. Each round costs the whole body, so a body
    /// that has not settled after [`MAX_WALKS`] keeps all its names apart.
    fn walk(&mut self, stmts: &'a [PreHirStmt], entry: State) {
        for _ in 0..MAX_WALKS {
            let before = self.labels.clone();
            self.list(stmts, entry.clone());
            if self.labels == before {
                return;
            }
        }
        self.part_every_pair();
    }

    fn part_every_pair(&mut self) {
        for group in &self.groups {
            for (i, a) in group.iter().enumerate() {
                let later = group[i + 1..].iter();
                self.found.extend(later.map(|b| sorted_var_pair(a, b)));
            }
        }
    }
}

/// The pairs, among names `copies` connects, that one variable cannot hold.
/// `locals` says which of them hold nothing until they are assigned.
pub(super) fn collect_interfering_pairs(
    stmts: &[PreHirStmt],
    copies: &HashSet<(String, String)>,
    locals: &[PreHirBinding],
    is_64bit: bool,
) -> HashSet<(String, String)> {
    let widths = declared_widths(locals, is_64bit);
    let mut analysis = Interference::over(copy_groups(copies), widths);
    if !analysis.groups.is_empty() {
        let entry = analysis.entry(locals);
        analysis.walk(stmts, entry);
    }
    analysis.found
}
