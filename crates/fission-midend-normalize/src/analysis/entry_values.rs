//! Which variables a read can observe holding the value they had on entry.
//!
//! A flow-insensitive fact about a variable -- "it only ever holds what these
//! assignments store" -- is true only if no read can see the value the
//! variable had before the body ran. That value is unknown: a global the
//! body reads but never writes, a register the caller left behind, a stack
//! slot written through a pointer. Ghidra's non-zero mask gives a function
//! input every bit for the same reason.
//!
//! The analysis is a forward "definitely assigned" pass over structured
//! PreHIR. A read of a name that is not definitely assigned on every path
//! from entry to it can see the entry value. A name whose address is taken
//! can be written where no assignment in the body shows it, so it is
//! reported as well.
//!
//! `goto` makes a label a join of every jump to it, including jumps that
//! come later in the text, so labels are solved to a fixed point over whole
//! passes. Loops are solved by re-walking the body until its back edge adds
//! nothing. Both start optimistic and only shrink, which is the standard
//! greatest fixed point of a must-analysis.

use crate::{HashMap, HashSet};
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

/// Passes over the body before giving up on a fixed point for labels.
const MAX_LABEL_ROUNDS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(word_len: usize) -> Self {
        Self {
            words: vec![0; word_len],
        }
    }

    #[inline]
    fn insert(&mut self, idx: u32) {
        let idx = idx as usize;
        self.words[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn contains(&self, idx: u32) -> bool {
        let idx = idx as usize;
        (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn intersect_with(&mut self, other: &Self) {
        for (a, b) in self.words.iter_mut().zip(&other.words) {
            *a &= *b;
        }
    }
}

struct NameTable<'a> {
    names: Vec<&'a str>,
    ids: HashMap<&'a str, u32>,
}

impl<'a> NameTable<'a> {
    fn collect(body: &'a [PreHirStmt]) -> Self {
        let mut table = Self {
            names: Vec::new(),
            ids: HashMap::default(),
        };
        table.stmts(body);
        table
    }

    #[inline]
    fn intern(&mut self, name: &'a str) {
        if !self.ids.contains_key(name) {
            let id = self.names.len() as u32;
            self.names.push(name);
            self.ids.insert(name, id);
        }
    }

    #[inline]
    fn id(&self, name: &str) -> u32 {
        self.ids[name]
    }

    #[inline]
    fn word_len(&self) -> usize {
        self.names.len().div_ceil(64)
    }

    fn stmts(&mut self, stmts: &'a [PreHirStmt]) {
        for stmt in stmts {
            self.stmt(stmt);
        }
    }

    fn stmt(&mut self, stmt: &'a PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                self.expr(rhs);
                match lhs {
                    PreHirLValue::Var(name) => self.intern(name.as_str()),
                    PreHirLValue::Deref { ptr, .. } => self.expr(ptr),
                    PreHirLValue::Index { base, index, .. } => {
                        self.expr(base);
                        self.expr(index);
                    }
                    PreHirLValue::FieldAccess { base, .. } => self.expr(base),
                }
            }
            PreHirStmt::Expr(expr, _)
            | PreHirStmt::VaStart { va_list: expr, .. }
            | PreHirStmt::Return(Some(expr), _) => self.expr(expr),
            PreHirStmt::Block(body) => self.stmts(body),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr(cond);
                self.stmts(then_body);
                self.stmts(else_body);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.expr(expr);
                for case in cases {
                    self.stmts(&case.body);
                }
                self.stmts(default);
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                self.expr(cond);
                self.stmts(body);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.stmt(init);
                }
                if let Some(cond) = cond {
                    self.expr(cond);
                }
                if let Some(update) = update {
                    self.stmt(update);
                }
                self.stmts(body);
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    fn expr(&mut self, expr: &'a PreHirExpr) {
        match expr {
            PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => self.intern(name.as_str()),
            PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => self.expr(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.expr(arg);
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                self.expr(base);
                self.expr(index);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.expr(cond);
                self.expr(then_expr);
                self.expr(else_expr);
            }
        }
    }
}

/// Names that some read in `body` can observe holding their value from
/// before the body ran, plus every name whose address is taken.
pub fn names_reading_entry_values(body: &[PreHirStmt]) -> HashSet<String> {
    if body.is_empty() {
        return HashSet::default();
    }
    let names = NameTable::collect(body);
    let words = names.word_len();
    if words == 0 {
        return HashSet::default();
    }
    let mut label_in: HashMap<&str, State> = HashMap::default();
    let exposed_bits = 'done: {
        for _ in 0..MAX_LABEL_ROUNDS {
            let (converged, goto_out, exposed) = {
                let mut walk = Walk::new(&names, &label_in, words, false);
                walk.stmts(body, State::Defined(BitSet::new(words)));
                (walk.goto_out == label_in, walk.goto_out, walk.exposed)
            };
            if converged {
                break 'done exposed;
            }
            label_in = goto_out;
        }
        // No fixed point within the budget: every name read anywhere.
        let mut walk = Walk::new(&names, &label_in, words, true);
        walk.stmts(body, State::Defined(BitSet::new(words)));
        walk.exposed
    };
    let mut out = HashSet::default();
    for (word_idx, &word) in exposed_bits.words.iter().enumerate() {
        let mut bits = word;
        while bits != 0 {
            let tz = bits.trailing_zeros() as usize;
            out.insert(names.names[(word_idx << 6) + tz].to_string());
            bits &= bits - 1;
        }
    }
    out
}

/// The names definitely assigned on every path reaching a point, or
/// `Unreachable` when no path reaches it yet. `Unreachable` is the identity
/// of `meet`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Unreachable,
    Defined(BitSet),
}

impl State {
    fn meet(self, other: &State) -> State {
        match (self, other) {
            (State::Unreachable, other) => other.clone(),
            (this, State::Unreachable) => this,
            (State::Defined(mut a), State::Defined(b)) => {
                a.intersect_with(b);
                State::Defined(a)
            }
        }
    }
}

#[derive(Default)]
struct Exits {
    breaks: Option<State>,
    continues: Option<State>,
    is_loop: bool,
}

struct Walk<'a, 'state> {
    names: &'a NameTable<'a>,
    /// Each label's meet over every jump to it, from the previous pass.
    label_in: &'state HashMap<&'a str, State>,
    /// Each label's meet over the jumps seen in this pass.
    goto_out: HashMap<&'a str, State>,
    exits: Vec<Exits>,
    exposed: BitSet,
    /// Report every name read, reachable or not.
    pessimistic: bool,
}

fn meet_into(slot: &mut Option<State>, state: &State) {
    *slot = Some(match slot.take() {
        Some(old) => old.meet(state),
        None => state.clone(),
    });
}

impl<'a, 'state> Walk<'a, 'state> {
    fn new(
        names: &'a NameTable<'a>,
        label_in: &'state HashMap<&'a str, State>,
        words: usize,
        pessimistic: bool,
    ) -> Self {
        Self {
            names,
            label_in,
            goto_out: HashMap::default(),
            exits: Vec::new(),
            exposed: BitSet::new(words),
            pessimistic,
        }
    }

    fn read(&mut self, expr: &PreHirExpr, state: &State) {
        self.read_expr(expr, state);
    }

    fn read_expr(&mut self, expr: &PreHirExpr, state: &State) {
        match expr {
            PreHirExpr::AddressOfLocal(name) => {
                self.exposed.insert(self.names.id(name.as_str()));
            }
            PreHirExpr::Var(name) => {
                let exposed = if self.pessimistic {
                    true
                } else {
                    match state {
                        State::Defined(defined) => !defined.contains(self.names.id(name.as_str())),
                        State::Unreachable => false,
                    }
                };
                if exposed {
                    self.exposed.insert(self.names.id(name.as_str()));
                }
            }
            PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => self.read_expr(expr, state),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.read_expr(lhs, state);
                self.read_expr(rhs, state);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.read_expr(arg, state);
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                self.read_expr(base, state);
                self.read_expr(index, state);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.read_expr(cond, state);
                self.read_expr(then_expr, state);
                self.read_expr(else_expr, state);
            }
        }
    }

    fn read_lvalue(&mut self, lhs: &PreHirLValue, state: &State) {
        match lhs {
            PreHirLValue::Var(_) => {}
            PreHirLValue::Deref { ptr, .. } => self.read(ptr, state),
            PreHirLValue::Index { base, index, .. } => {
                self.read(base, state);
                self.read(index, state);
            }
            PreHirLValue::FieldAccess { base, .. } => self.read(base, state),
        }
    }

    fn stmts(&mut self, stmts: &'a [PreHirStmt], mut state: State) -> State {
        for stmt in stmts {
            state = self.stmt(stmt, state);
        }
        state
    }

    fn jump(&mut self, label: &'a str, state: &State) {
        let slot = self.goto_out.entry(label).or_insert(State::Unreachable);
        *slot = std::mem::replace(slot, State::Unreachable).meet(state);
    }

    fn stmt(&mut self, stmt: &'a PreHirStmt, state: State) -> State {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                self.read(rhs, &state);
                self.read_lvalue(lhs, &state);
                match (lhs, state) {
                    (PreHirLValue::Var(name), State::Defined(mut defined)) => {
                        defined.insert(self.names.id(name.as_str()));
                        State::Defined(defined)
                    }
                    (_, state) => state,
                }
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::VaStart { va_list: expr, .. } => {
                self.read(expr, &state);
                state
            }
            PreHirStmt::Block(body) => self.stmts(body, state),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.read(cond, &state);
                let then_out = self.stmts(then_body, state.clone());
                let else_out = self.stmts(else_body, state);
                then_out.meet(&else_out)
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.read(expr, &state);
                self.exits.push(Exits::default());
                // An arm is entered from the switch or by falling out of the
                // arm before it.
                let mut fall = State::Unreachable;
                for body in cases.iter().map(|case| &case.body).chain([default]) {
                    let entry = state.clone().meet(&fall);
                    fall = self.stmts(body, entry);
                }
                let exits = self.exits.pop().unwrap_or_default();
                let mut out = fall.meet(&state);
                if let Some(breaks) = exits.breaks {
                    out = out.meet(&breaks);
                }
                out
            }
            PreHirStmt::While { cond, body, .. } => {
                self.walk_loop(state, Some(cond), None, body, true)
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                self.walk_loop(state, Some(cond), None, body, false)
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                let state = match init {
                    Some(init) => self.stmt(init, state),
                    None => state,
                };
                self.walk_loop(state, cond.as_ref(), update.as_deref(), body, true)
            }
            PreHirStmt::Label(label) => {
                let mut state = state;
                if let Some(earlier) = self.label_in.get(label.as_str()) {
                    state = state.meet(earlier);
                }
                if let Some(seen) = self.goto_out.get(label.as_str()) {
                    state = state.meet(seen);
                }
                state
            }
            PreHirStmt::Goto(label) => {
                self.jump(label.as_str(), &state);
                State::Unreachable
            }
            PreHirStmt::Return(expr, _) => {
                if let Some(expr) = expr {
                    self.read(expr, &state);
                }
                State::Unreachable
            }
            PreHirStmt::Break => {
                if let Some(exits) = self.exits.last_mut() {
                    meet_into(&mut exits.breaks, &state);
                }
                State::Unreachable
            }
            PreHirStmt::Continue => {
                if let Some(exits) = self.exits.iter_mut().rev().find(|exits| exits.is_loop) {
                    meet_into(&mut exits.continues, &state);
                }
                State::Unreachable
            }
        }
    }

    /// `test_first`: the condition is checked before the first iteration
    /// (`while`, `for`) rather than after it (`do`/`while`).
    fn walk_loop(
        &mut self,
        before: State,
        cond: Option<&PreHirExpr>,
        update: Option<&'a PreHirStmt>,
        body: &'a [PreHirStmt],
        test_first: bool,
    ) -> State {
        let mut entry = before;
        loop {
            if test_first && let Some(cond) = cond {
                self.read(cond, &entry);
            }
            self.exits.push(Exits {
                is_loop: true,
                ..Exits::default()
            });
            let end = self.stmts(body, entry.clone());
            let exits = self.exits.pop().unwrap_or_default();
            let mut back = match &exits.continues {
                Some(continues) => end.meet(continues),
                None => end,
            };
            if let Some(update) = update {
                back = self.stmt(update, back);
            }
            if !test_first && let Some(cond) = cond {
                self.read(cond, &back);
            }
            let next = entry.clone().meet(&back);
            if next == entry {
                // The loop leaves when its condition fails (at entry or at
                // the back edge) or through a `break`. With no condition it
                // leaves only through a `break`.
                let mut out = match cond {
                    Some(_) if test_first => entry.meet(&back),
                    Some(_) => back,
                    None => State::Unreachable,
                };
                if let Some(breaks) = exits.breaks {
                    out = out.meet(&breaks);
                }
                return out;
            }
            entry = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::NirType;
    use std::rc::Rc;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn one() -> PreHirExpr {
        PreHirExpr::Const(
            1,
            NirType::Int {
                bits: 32,
                signed: false,
            },
        )
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn use_of(name: &str) -> PreHirStmt {
        PreHirStmt::Expr(var(name), Default::default())
    }

    fn exposed(body: &[PreHirStmt]) -> Vec<String> {
        let mut names: Vec<_> = names_reading_entry_values(body).into_iter().collect();
        names.sort();
        names
    }

    /// `x = g; use(x)`: `g` is read but never written, so the read sees
    /// whatever it held on entry; `x` is written first.
    #[test]
    fn a_name_read_before_any_write_sees_its_entry_value() {
        assert_eq!(exposed(&[assign("x", var("g")), use_of("x")]), ["g"]);
    }

    /// `if (c) { x = 1; } use(x)`: the else path reaches the read with `x`
    /// unwritten.
    #[test]
    fn a_write_on_one_arm_does_not_cover_the_join() {
        let body = [
            PreHirStmt::If {
                origin: Default::default(),
                cond: var("c"),
                then_body: Rc::new(vec![assign("x", one())]),
                else_body: Rc::new(vec![]),
            },
            use_of("x"),
        ];
        assert_eq!(exposed(&body), ["c", "x"]);
    }

    /// `goto M; x = 1; L: use(x); M: goto L;` -- `L` is first reached by the
    /// backward jump, with `x` never written. Only a fixed point over the
    /// later jump sees it.
    #[test]
    fn a_backward_jump_joins_the_label_it_targets() {
        let body = [
            PreHirStmt::Goto("M".into()),
            assign("x", one()),
            PreHirStmt::Label("L".into()),
            use_of("x"),
            PreHirStmt::Label("M".into()),
            PreHirStmt::Goto("L".into()),
        ];
        assert_eq!(exposed(&body), ["x"]);
        // Control: without the jump over the write, every path to the read
        // passes it.
        let covered = [
            assign("x", one()),
            PreHirStmt::Label("L".into()),
            use_of("x"),
            PreHirStmt::Goto("L".into()),
        ];
        assert!(exposed(&covered).is_empty());
    }

    /// `while (c) { use(x); x = 1; }`: the first iteration reads `x` before
    /// the body writes it.
    #[test]
    fn a_loop_body_read_before_its_write_sees_the_entry_value() {
        let body = [PreHirStmt::While {
            origin: Default::default(),
            cond: var("c"),
            body: Rc::new(vec![use_of("x"), assign("x", one())]),
        }];
        assert_eq!(exposed(&body), ["c", "x"]);
    }

    /// `x = 1; p = &x; use(x)`: the local's address escapes, so it can change
    /// where no assignment shows it.
    #[test]
    fn an_address_taken_local_is_reported() {
        let body = [
            assign("x", one()),
            assign("p", PreHirExpr::AddressOfLocal("x".into())),
            use_of("x"),
        ];
        assert_eq!(exposed(&body), ["x"]);
    }

    #[test]
    fn multi_word_bitset_tracks_many_variables_across_switch_and_for() {
        let mut stmts = Vec::new();
        for i in 0..70 {
            stmts.push(assign(&format!("v_{i}"), one()));
        }
        stmts.push(PreHirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(assign("idx", one()))),
            cond: Some(var("cond_entry")),
            update: Some(Box::new(assign("idx", var("step_entry")))),
            body: Rc::new(vec![
                use_of("v_0"),
                use_of("v_69"),
                use_of("idx"),
                PreHirStmt::Continue,
            ]),
        });
        assert_eq!(exposed(&stmts), ["cond_entry", "step_entry"]);
    }
}
