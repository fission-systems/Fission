//! Piece assignments of a full register write that no read can observe.
//!
//! A register the function reads at several widths is split into disjoint
//! pieces, and every write that covers more than one of them is emitted as
//! the write itself plus one assignment per piece
//! ([`PreviewBuilder::ssa_definition_piece_stmts`]). A read that sees only
//! that one write reads the write's own binding, not the pieces; the pieces
//! matter only to a read that mixes them with another write. When every path
//! from the write redefines a piece before any such read, its assignment
//! stores a value nothing reads -- and, being a narrow view of a wider
//! value, prints as a truncation of it: a pointer stored as its low byte.
//!
//! The question is asked of the probe lowering, which lowers every block
//! with the final plan: what each block reads is what its statements read.
//! The walk is backward name liveness over the heritage CFG. Whatever it
//! does not model reads everything: a call other than a flag intrinsic (a
//! later arity pass may give it more register arguments), a statement other
//! than an assignment,
//! expression, block or `if`, and any terminator but a branch. A return
//! reads everything but the plan's own names for storage outside the return
//! registers -- the only names a return can be given later are the return
//! registers'.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// Names live at a point: either exactly `Names`, or every name but `AllBut`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Liveness {
    Names(BTreeSet<String>),
    AllBut(BTreeSet<String>),
}

impl Liveness {
    fn none() -> Self {
        Self::Names(BTreeSet::new())
    }

    fn everything() -> Self {
        Self::AllBut(BTreeSet::new())
    }

    fn contains(&self, name: &str) -> bool {
        match self {
            Self::Names(names) => names.contains(name),
            Self::AllBut(dead) => !dead.contains(name),
        }
    }

    fn define(&mut self, name: &str) {
        match self {
            Self::Names(names) => {
                names.remove(name);
            }
            Self::AllBut(dead) => {
                dead.insert(name.to_string());
            }
        }
    }

    fn read(&mut self, name: &str) {
        match self {
            Self::Names(names) => {
                names.insert(name.to_string());
            }
            Self::AllBut(dead) => {
                dead.remove(name);
            }
        }
    }

    fn union_with(&mut self, other: &Self) {
        match (&mut *self, other) {
            (Self::Names(a), Self::Names(b)) => a.extend(b.iter().cloned()),
            (Self::AllBut(dead), Self::Names(live)) => dead.retain(|name| !live.contains(name)),
            (Self::Names(live), Self::AllBut(dead)) => {
                let dead = dead.iter().filter(|name| !live.contains(*name)).cloned();
                *self = Self::AllBut(dead.collect());
            }
            (Self::AllBut(a), Self::AllBut(b)) => a.retain(|name| b.contains(name)),
        }
    }

    /// Add what `expr` reads.
    fn read_expr(&mut self, expr: &PreHirExpr) {
        match expr {
            PreHirExpr::Var(name) => self.read(name),
            // A flag intrinsic reads its operands; any other call may take
            // more register arguments than it shows yet.
            PreHirExpr::Call { target, args, .. }
                if crate::midend::support::is_pure_intrinsic_call(target) =>
            {
                args.iter().for_each(|arg| self.read_expr(arg));
            }
            PreHirExpr::Call { .. } => *self = Self::everything(),
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => self.read_expr(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.read_expr(lhs);
                self.read_expr(rhs);
            }
            PreHirExpr::Index { base, index, .. } => {
                self.read_expr(base);
                self.read_expr(index);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.read_expr(cond);
                self.read_expr(then_expr);
                self.read_expr(else_expr);
            }
            PreHirExpr::AddressOfLocal(name) => self.read(name),
            PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => {}
        }
    }
}

/// Write binding -> its piece values and their names, in emitted order.
type PieceWrites = BTreeMap<String, Vec<(SsaValueId, String)>>;

/// For each statement of `stmts`, the piece value it assigns, if it is one of
/// the piece assignments that directly follow their write.
fn piece_marks(writes: &PieceWrites, stmts: &[PreHirStmt]) -> Vec<Option<SsaValueId>> {
    let mut marks = vec![None; stmts.len()];
    for (index, stmt) in stmts.iter().enumerate() {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(write),
            ..
        } = stmt
        else {
            continue;
        };
        let Some(pieces) = writes.get(write) else {
            continue;
        };
        let following = &stmts[index + 1..];
        if following.len() >= pieces.len()
            && following.iter().zip(pieces).all(|(stmt, (_, name))| {
                matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(lhs), .. } if lhs == name)
            })
        {
            for (offset, (value, _)) in pieces.iter().enumerate() {
                marks[index + 1 + offset] = Some(*value);
            }
        }
    }
    marks
}

struct PieceSites<'p> {
    writes: &'p PieceWrites,
    /// Liveness at a return.
    at_return: Liveness,
}

impl PieceSites<'_> {
    /// Liveness before `stmts`, given liveness after them. With `dead`, also
    /// record each piece assignment whose name is not live after it.
    fn before(
        &self,
        stmts: &[PreHirStmt],
        mut live: Liveness,
        dead: &mut Option<&mut BTreeSet<SsaValueId>>,
    ) -> Liveness {
        let marks = piece_marks(self.writes, stmts);
        for (stmt, mark) in stmts.iter().zip(marks).rev() {
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    if let (Some(value), PreHirLValue::Var(name)) = (mark, lhs)
                        && !live.contains(name)
                    {
                        if let Some(dead) = dead.as_deref_mut() {
                            dead.insert(value);
                        }
                        // Not emitted: it neither defines nor reads.
                        continue;
                    }
                    match lhs {
                        PreHirLValue::Var(name) => live.define(name),
                        PreHirLValue::Deref { ptr, .. } => live.read_expr(ptr),
                        PreHirLValue::Index { base, index, .. } => {
                            live.read_expr(base);
                            live.read_expr(index);
                        }
                        PreHirLValue::FieldAccess { base, .. } => live.read_expr(base),
                    }
                    live.read_expr(rhs);
                }
                PreHirStmt::Expr(expr, _) => live.read_expr(expr),
                PreHirStmt::Block(body) => live = self.before(body, live, dead),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let mut then_live = self.before(then_body, live.clone(), dead);
                    let else_live = self.before(else_body, live, dead);
                    then_live.union_with(&else_live);
                    live = then_live;
                    live.read_expr(cond);
                }
                PreHirStmt::Return(value, _) => {
                    live = self.at_return.clone();
                    if let Some(value) = value {
                        live.read_expr(value);
                    }
                }
                _ => live = Liveness::everything(),
            }
        }
        live
    }
}

/// Remove the piece assignments of `dead` values from `stmts`.
fn strip_dead_pieces(
    writes: &PieceWrites,
    dead: &BTreeSet<SsaValueId>,
    stmts: &mut Vec<PreHirStmt>,
) {
    let marks = piece_marks(writes, stmts);
    let mut index = 0;
    stmts.retain(|_| {
        let keep = !marks[index].is_some_and(|value| dead.contains(&value));
        index += 1;
        keep
    });
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body) => strip_dead_pieces(writes, dead, std::rc::Rc::make_mut(body)),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                strip_dead_pieces(writes, dead, std::rc::Rc::make_mut(then_body));
                strip_dead_pieces(writes, dead, std::rc::Rc::make_mut(else_body));
            }
            _ => {}
        }
    }
}

impl<'a> PreviewBuilder<'a> {
    /// Each multi-piece write's binding, with its pieces' values and names.
    fn ssa_piece_writes(&self) -> PieceWrites {
        let mut writes = BTreeMap::new();
        for (site, pieces) in &self.scalar_ssa.operation_outputs {
            let Some(write) = self.ssa_emission.operation_bindings.get(site) else {
                continue;
            };
            if self.ssa_write_is_lane_web(pieces) {
                continue;
            }
            let Some(named) = pieces
                .iter()
                .map(|piece| {
                    self.ssa_emission
                        .bindings
                        .get(&piece.value)
                        .map(|name| (piece.value, name.clone()))
                })
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            writes.insert(write.clone(), named);
        }
        writes
    }

    /// Piece values of multi-piece writes whose assignment no read observes,
    /// from the probe lowering of every block under the final plan.
    pub(super) fn ssa_dead_definition_pieces(
        &self,
        bodies: &[Vec<PreHirStmt>],
        terminators: &[LoweredTerminator],
    ) -> BTreeSet<SsaValueId> {
        let writes = self.ssa_piece_writes();
        if writes.is_empty() || bodies.len() != self.analysis.heritage_successors.len() {
            return BTreeSet::new();
        }
        // Names a return may still be given later are the return registers';
        // every other name the plan made is the plan's own and is not.
        let plan_names_outside_return: BTreeSet<String> = self
            .ssa_emission
            .bindings
            .iter()
            .filter(|(value, _)| {
                !self.ssa_storage_is_return_piece(self.scalar_ssa.values[value.0 as usize].storage)
            })
            .map(|(_, name)| name.clone())
            .collect();
        let return_names: BTreeSet<&String> = self
            .ssa_emission
            .bindings
            .iter()
            .filter(|(value, _)| {
                self.ssa_storage_is_return_piece(self.scalar_ssa.values[value.0 as usize].storage)
            })
            .map(|(_, name)| name)
            .collect();
        let sites = PieceSites {
            writes: &writes,
            at_return: Liveness::AllBut(
                plan_names_outside_return
                    .into_iter()
                    .filter(|name| !return_names.contains(name))
                    .collect(),
            ),
        };
        let at_exit = |block: usize, live_in: &[Liveness]| -> Liveness {
            match &terminators[block] {
                LoweredTerminator::Fallthrough(_) | LoweredTerminator::Goto(_) => {
                    let mut live = Liveness::none();
                    for &succ in &self.analysis.heritage_successors[block] {
                        live.union_with(&live_in[succ]);
                    }
                    live
                }
                LoweredTerminator::Cond { cond, .. } => {
                    let mut live = Liveness::none();
                    for &succ in &self.analysis.heritage_successors[block] {
                        live.union_with(&live_in[succ]);
                    }
                    live.read_expr(cond);
                    live
                }
                LoweredTerminator::Return(value, _) => {
                    let mut live = sites.at_return.clone();
                    if let Some(value) = value {
                        live.read_expr(value);
                    }
                    live
                }
                LoweredTerminator::Switch { .. } | LoweredTerminator::Unsupported { .. } => {
                    Liveness::everything()
                }
            }
        };
        let mut live_in = vec![Liveness::none(); bodies.len()];
        loop {
            let mut changed = false;
            for block in (0..bodies.len()).rev() {
                let live = sites.before(&bodies[block], at_exit(block, &live_in), &mut None);
                if live != live_in[block] {
                    live_in[block] = live;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut dead = BTreeSet::new();
        for (block, body) in bodies.iter().enumerate() {
            sites.before(body, at_exit(block, &live_in), &mut Some(&mut dead));
        }
        dead
    }

    /// Drop the dead piece assignments from bodies lowered before the plan
    /// knew them dead.
    pub(super) fn strip_ssa_dead_pieces(&self, stmts: &mut Vec<PreHirStmt>) {
        if self.ssa_emission.dead_pieces.is_empty() {
            return;
        }
        strip_dead_pieces(
            &self.ssa_piece_writes(),
            &self.ssa_emission.dead_pieces,
            stmts,
        );
    }
}
