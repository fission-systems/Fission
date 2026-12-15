//! Definition-scoped type evidence for PreHIR bindings (#1503).
//!
//! The binding pass (`type_infer.rs`) keeps one definition per name: the first
//! assignment met in tree order. A name that holds several values -- a reused
//! register carrier, a loop-carried value, a value assigned in both arms of an
//! `if` -- gets whichever definition the walk reaches first. Swapping two
//! equivalent `if` arms (with the condition negated) changes the result, and a
//! copy `x = y` reads *some* definition of `y`, not the one that reaches the
//! copy.
//!
//! This module computes the order-independent answer. Every `name = rhs`
//! statement is its own definition with its own type variable:
//!
//! * a definition's seed comes from its right-hand side alone ([`DefSeed`]);
//! * a copy `x = y` (or `x = (T)y` with no type of its own, or `x = y + k`)
//!   reads the definitions of `y` that *reach the copy*, found by a
//!   reaching-definitions walk over the structured body ([`ReachingWalk`]);
//! * a binding's type is the join of all its definitions over
//!   [`TypeLattice`], whose top is an explicit conflict, reported with its
//!   [`TypeConflict`] kind.
//!
//! Today the result is published as evidence (`variables[].type_evidence` in
//! the decompile JSON). It does not yet replace the binding pass's choice. A
//! measured trial of that switch changed 72 of 33,537 functions on a FreshBench
//! slice, with mixed results. Most conflicting bindings are reused carriers,
//! which lifetime splitting (#182) has to separate; type inference cannot
//! pick one right type for them.
//!
//! The join is commutative, associative and idempotent (tested exhaustively
//! over a representative element set), so the result does not depend on
//! statement order or on which arm of an `if` comes first. The solver is a
//! worklist over definition ids in ascending order, so it is deterministic.
//!
//! Bounds. Each type variable only moves up the lattice, and the lattice has
//! finite height ([`LATTICE_HEIGHT`]) because the solver never builds a type:
//! every exact type is a seed taken from the body. So a definition changes at
//! most `LATTICE_HEIGHT` times and the worklist runs at most
//! `LATTICE_HEIGHT * definitions` updates. That bound is checked; exceeding it
//! (or the statement-visit budget of the reaching walk, which guards against
//! Rc-shared bodies multiplying the walk) marks the result
//! [`DefScopedTypes::exhausted`], and then nothing is published rather than
//! a partial or guessed type.

use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Strict increases one type variable can make. The longest chain climbs the
/// zero constants by width and signedness (`Zero(u8) < Zero(s8) < ... <
/// Zero(s64)`, 8 steps) and then `Exact(Ptr(Unknown)) < Exact(Ptr(T)) <
/// PointerMixed < Conflict`; 16 leaves margin. `join_chains_fit_the_lattice_
/// height` checks the bound on a representative set.
pub(crate) const LATTICE_HEIGHT: usize = 16;

/// Statement visits the reaching walk may make before it gives up. A loop
/// body is walked until its entry state is stable (normally twice), and
/// PreHIR bodies are `Rc`-shared, so the walk is bounded separately from the
/// body's size.
const STATEMENT_VISIT_BUDGET: usize = 1 << 20;

/// The definition name of a return site. A `return x` is numbered and solved
/// like a copy `<site> = x`, so it reads the definitions of `x` that reach
/// it. The name cannot be a PreHIR name, and it is never a binding.
const RETURN_SITE: &str = "\0return";

/// Why the definitions of one binding have no common type. Classified from
/// the set of the binding's own definition values, so it does not depend on
/// the order the join met them in (the lattice top itself carries no kind:
/// a kind on the top would make the join non-associative).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TypeConflict {
    /// Integer definitions of different widths.
    Width,
    /// Different scalar classes (bool / int / float / aggregate) other than
    /// pointer vs integer.
    Class,
    /// A pointer definition and a non-zero integer (or other non-pointer)
    /// definition.
    PointerInteger,
    /// The binding's own definitions agree, but a value one of them copies
    /// already conflicts.
    Inherited,
}

impl TypeConflict {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Width => "width",
            Self::Class => "class",
            Self::PointerInteger => "pointer_integer",
            Self::Inherited => "inherited",
        }
    }
}

/// The value of one type variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeLattice {
    /// No evidence.
    Bottom,
    /// Only integer zero constants. Zero is a value of every scalar type (a
    /// null pointer, `false`, `0` of any width), so it takes the type of any
    /// other definition it meets.
    Zero(NirType),
    Exact(NirType),
    /// Integer definitions of one width that disagree on signedness. A
    /// definition's signedness is the default view of its operation, not a
    /// fact about the variable; the signedness is left to use evidence
    /// (a signed use wins, #1464).
    SignMixed(u32),
    /// Pointer definitions whose known pointees differ: a pointer, pointee
    /// unknown.
    PointerMixed,
    /// No common type. Reported, never resolved by order.
    Conflict,
}

impl TypeLattice {
    /// The type this evidence supports, if it supports one.
    pub(crate) fn resolved_type(&self) -> Option<NirType> {
        match self {
            Self::Zero(ty) | Self::Exact(ty) => Some(ty.clone()),
            Self::PointerMixed => Some(NirType::Ptr(Box::new(NirType::Unknown))),
            Self::Bottom | Self::SignMixed(_) | Self::Conflict => None,
        }
    }
}

fn type_bits(ty: &NirType, pointer_bits: u32) -> Option<u32> {
    match ty {
        NirType::Bool => Some(8),
        NirType::Int { bits, .. } | NirType::Float { bits } => Some(*bits),
        NirType::Ptr(_) => Some(pointer_bits),
        NirType::Aggregate { size, .. } => Some(size.saturating_mul(8)),
        NirType::Vector(shape) => Some((shape.bytes() * 8) as u32),
        NirType::Unknown => None,
    }
}

fn join_exact(a: &NirType, b: &NirType) -> TypeLattice {
    if a == b {
        return TypeLattice::Exact(a.clone());
    }
    match (a, b) {
        (NirType::Ptr(x), NirType::Ptr(y)) => {
            if **x == NirType::Unknown {
                TypeLattice::Exact(b.clone())
            } else if **y == NirType::Unknown {
                TypeLattice::Exact(a.clone())
            } else {
                TypeLattice::PointerMixed
            }
        }
        // Same bits, different signedness: no decision here (see
        // `SignMixed`).
        (NirType::Int { bits: a_bits, .. }, NirType::Int { bits: b_bits, .. })
            if a_bits == b_bits =>
        {
            TypeLattice::SignMixed(*a_bits)
        }
        (NirType::Int { .. }, NirType::Int { .. }) => TypeLattice::Conflict,
        (NirType::Ptr(_), _) | (_, NirType::Ptr(_)) => TypeLattice::Conflict,
        _ => TypeLattice::Conflict,
    }
}

/// The join of two zero constants: the wider integer, signed if either is.
/// Componentwise max, so it is associative.
fn widest_zero(a: &NirType, b: &NirType) -> NirType {
    match (a, b) {
        (
            NirType::Int {
                bits: a_bits,
                signed: a_signed,
            },
            NirType::Int {
                bits: b_bits,
                signed: b_signed,
            },
        ) => NirType::Int {
            bits: (*a_bits).max(*b_bits),
            signed: *a_signed || *b_signed,
        },
        _ => a.clone(),
    }
}

/// Least upper bound of two lattice values.
pub(crate) fn join(a: &TypeLattice, b: &TypeLattice, pointer_bits: u32) -> TypeLattice {
    use TypeLattice::*;
    match (a, b) {
        (Bottom, x) | (x, Bottom) => x.clone(),
        (Conflict, _) | (_, Conflict) => Conflict,
        (Zero(x), Zero(y)) => Zero(widest_zero(x, y)),
        (Zero(_), other) | (other, Zero(_)) => other.clone(),
        (SignMixed(a), SignMixed(b)) => {
            if a == b {
                SignMixed(*a)
            } else {
                Conflict
            }
        }
        (SignMixed(bits), Exact(NirType::Int { bits: other, .. }))
        | (Exact(NirType::Int { bits: other, .. }), SignMixed(bits)) => {
            if bits == other {
                SignMixed(*bits)
            } else {
                Conflict
            }
        }
        (SignMixed(_), _) | (_, SignMixed(_)) => Conflict,
        (Exact(x), Exact(y)) => join_exact(x, y),
        (PointerMixed, PointerMixed) => PointerMixed,
        (PointerMixed, Exact(ty)) | (Exact(ty), PointerMixed) => {
            if matches!(ty, NirType::Ptr(_)) {
                PointerMixed
            } else {
                Conflict
            }
        }
    }
}

fn is_pointer_like(value: &TypeLattice) -> bool {
    matches!(
        value,
        TypeLattice::Exact(NirType::Ptr(_)) | TypeLattice::PointerMixed
    )
}

/// Why `values` (one binding's definition values) have no common type.
fn classify_conflict(values: &[&TypeLattice], pointer_bits: u32) -> TypeConflict {
    let mut joined = TypeLattice::Bottom;
    for value in values
        .iter()
        .filter(|value| ***value != TypeLattice::Conflict)
    {
        joined = join(&joined, value, pointer_bits);
    }
    if joined != TypeLattice::Conflict {
        return TypeConflict::Inherited;
    }
    let pointer = values.iter().any(|value| is_pointer_like(value));
    let non_pointer = values.iter().any(|value| match value {
        TypeLattice::Exact(ty) => !matches!(ty, NirType::Ptr(_)),
        TypeLattice::SignMixed(_) => true,
        _ => false,
    });
    if pointer && non_pointer {
        return TypeConflict::PointerInteger;
    }
    let widths: BTreeSet<u32> = values
        .iter()
        .filter_map(|value| match value {
            TypeLattice::Exact(NirType::Int { bits, .. }) | TypeLattice::SignMixed(bits) => {
                Some(*bits)
            }
            _ => None,
        })
        .collect();
    let all_int = values.iter().all(|value| {
        matches!(
            value,
            TypeLattice::Exact(NirType::Int { .. })
                | TypeLattice::Zero(_)
                | TypeLattice::SignMixed(_)
                | TypeLattice::Bottom
                | TypeLattice::Conflict
        )
    });
    if all_int && widths.len() > 1 {
        TypeConflict::Width
    } else {
        TypeConflict::Class
    }
}

/// What a definition's right-hand side says before any copy is followed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DefSeed {
    /// Typed right-hand side.
    Typed(TypeLattice),
    /// `name = src`, `name = (Unknown)src` or `name = src + offset`
    /// (`PtrOffset`, which keeps its base's type): the type of the
    /// definitions of `src` that reach this statement.
    Copy {
        source: String,
        reaching: Vec<usize>,
    },
}

fn seed_for_rhs(rhs: &PreHirExpr) -> Option<String> {
    match rhs {
        PreHirExpr::Var(source) => Some(source.clone()),
        // Offsetting a value keeps its type: a pointer stays a pointer, and an
        // integer stepped by a constant (an induction displacement) stays an
        // integer. `expr_type` calls every `PtrOffset` a pointer.
        PreHirExpr::PtrOffset { base, .. } => match base.as_ref() {
            PreHirExpr::Var(source) => Some(source.clone()),
            _ => None,
        },
        PreHirExpr::Cast { ty, expr } if *ty == NirType::Unknown => match expr.as_ref() {
            PreHirExpr::Var(source) => Some(source.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn typed_seed(rhs: &PreHirExpr) -> TypeLattice {
    match rhs {
        PreHirExpr::Const(0, ty @ NirType::Int { .. }) => TypeLattice::Zero(ty.clone()),
        other => match expr_type(other) {
            NirType::Unknown => TypeLattice::Bottom,
            ty => TypeLattice::Exact(ty),
        },
    }
}

/// Reaching definitions per name: ids into [`ReachingWalk::defs`]. `None` is
/// an unreachable program point (after `return`, `goto`, `break`).
type ReachState = Option<BTreeMap<String, BTreeSet<usize>>>;

fn union_into(target: &mut ReachState, other: &ReachState) {
    let Some(other) = other else {
        return;
    };
    match target {
        None => *target = Some(other.clone()),
        Some(map) => {
            for (name, ids) in other {
                map.entry(name.clone())
                    .or_default()
                    .extend(ids.iter().copied());
            }
        }
    }
}

#[derive(Default)]
struct LoopFrame {
    breaks: ReachState,
    continues: ReachState,
    /// A `switch` takes `break` but not `continue`.
    is_switch: bool,
}

struct ReachingWalk {
    /// Definitions in preorder; the id is the index. A statement inside a
    /// loop body keeps one id across the walk's iterations of that body.
    defs: Vec<(String, DefSeed)>,
    /// Every definition id of each tracked name, for a `Label` (an unknown
    /// predecessor set: everything may reach it).
    all_defs: BTreeMap<String, BTreeSet<usize>>,
    /// Names some copy reads. Only their definitions are tracked; nothing
    /// asks where any other name's definitions reach.
    tracked: BTreeSet<String>,
    cursor: usize,
    visits: usize,
    visit_budget: usize,
    exhausted: bool,
    frames: Vec<LoopFrame>,
}

impl ReachingWalk {
    fn new(
        all_defs: &BTreeMap<String, BTreeSet<usize>>,
        defs: Vec<(String, DefSeed)>,
        visit_budget: usize,
    ) -> Self {
        let tracked: BTreeSet<String> = defs
            .iter()
            .filter_map(|(_, seed)| match seed {
                DefSeed::Copy { source, .. } => Some(source.clone()),
                DefSeed::Typed(_) => None,
            })
            .collect();
        let all_defs = all_defs
            .iter()
            .filter(|(name, _)| tracked.contains(name.as_str()))
            .map(|(name, ids)| (name.clone(), ids.clone()))
            .collect();
        Self {
            defs,
            all_defs,
            tracked,
            cursor: 0,
            visits: 0,
            visit_budget,
            exhausted: false,
            frames: Vec::new(),
        }
    }

    fn stmts(&mut self, stmts: &[PreHirStmt], mut state: ReachState) -> ReachState {
        for stmt in stmts {
            state = self.stmt(stmt, state);
            if self.exhausted {
                return None;
            }
        }
        state
    }

    fn stmt(&mut self, stmt: &PreHirStmt, state: ReachState) -> ReachState {
        self.visits += 1;
        if self.visits > self.visit_budget {
            self.exhausted = true;
            return None;
        }
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let id = self.cursor;
                self.cursor += 1;
                let Some(mut map) = state else {
                    return None;
                };
                if let DefSeed::Copy { source, reaching } = &mut self.defs[id].1 {
                    if let Some(ids) = map.get(source.as_str()) {
                        for reached in ids {
                            if !reaching.contains(reached) {
                                reaching.push(*reached);
                            }
                        }
                    }
                }
                if self.tracked.contains(name.as_str()) {
                    map.insert(name.clone(), BTreeSet::from([id]));
                }
                Some(map)
            }
            PreHirStmt::Block(body) => self.stmts(body, state),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let mut out = self.stmts(then_body, state.clone());
                let else_out = self.stmts(else_body, state);
                union_into(&mut out, &else_out);
                out
            }
            PreHirStmt::While { body, .. } => self.looped(body, None, state, true),
            PreHirStmt::DoWhile { body, .. } => self.looped(body, None, state, false),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                let state = match init {
                    Some(init) => self.stmt(init, state),
                    None => state,
                };
                self.looped(body, update.as_deref(), state, true)
            }
            PreHirStmt::Switch { cases, default, .. } => {
                // `break` inside a switch leaves the switch; `continue`
                // goes to the enclosing loop.
                self.frames.push(LoopFrame {
                    is_switch: true,
                    ..LoopFrame::default()
                });
                let mut out: ReachState = None;
                let mut fallthrough: ReachState = None;
                for body in cases
                    .iter()
                    .map(|case| &case.body)
                    .chain(std::iter::once(default))
                {
                    let mut entry = state.clone();
                    union_into(&mut entry, &fallthrough);
                    fallthrough = self.stmts(body, entry);
                    union_into(&mut out, &fallthrough);
                }
                let frame = self.frames.pop().unwrap_or_default();
                union_into(&mut out, &frame.breaks);
                // A switch without a default may match no case.
                if default.is_empty() {
                    union_into(&mut out, &state);
                }
                out
            }
            PreHirStmt::Label(_) => {
                // Unknown predecessors: any definition may reach a label.
                let mut out = state;
                union_into(&mut out, &Some(self.all_defs.clone()));
                out
            }
            PreHirStmt::Return(Some(rhs), _) if seed_for_rhs(rhs).is_some() => {
                let id = self.cursor;
                self.cursor += 1;
                if let (Some(map), DefSeed::Copy { source, reaching }) =
                    (&state, &mut self.defs[id].1)
                {
                    if let Some(ids) = map.get(source.as_str()) {
                        for reached in ids {
                            if !reaching.contains(reached) {
                                reaching.push(*reached);
                            }
                        }
                    }
                }
                None
            }
            PreHirStmt::Goto(_) | PreHirStmt::Return(_, _) => None,
            PreHirStmt::Break => {
                if let Some(frame) = self.frames.last_mut() {
                    union_into(&mut frame.breaks, &state);
                }
                None
            }
            PreHirStmt::Continue => {
                if let Some(frame) = self.frames.iter_mut().rev().find(|frame| !frame.is_switch) {
                    union_into(&mut frame.continues, &state);
                }
                None
            }
            PreHirStmt::Assign { .. } | PreHirStmt::Expr(_, _) | PreHirStmt::VaStart { .. } => {
                state
            }
        }
    }

    /// Walk a loop until the state at its head is stable. `test_first` loops
    /// (`while`, `for`) can exit from the head; `do while` exits after the
    /// body.
    fn looped(
        &mut self,
        body: &[PreHirStmt],
        update: Option<&PreHirStmt>,
        entry: ReachState,
        test_first: bool,
    ) -> ReachState {
        let start = self.cursor;
        let mut head = entry;
        loop {
            self.cursor = start;
            self.frames.push(LoopFrame::default());
            let body_out = self.stmts(body, head.clone());
            let frame = self.frames.pop().unwrap_or_default();
            let mut latch = body_out;
            union_into(&mut latch, &frame.continues);
            if let Some(update) = update {
                latch = self.stmt(update, latch);
            }
            if self.exhausted {
                return None;
            }
            let mut next_head = head.clone();
            union_into(&mut next_head, &latch);
            if next_head == head {
                let mut exit = if test_first { head } else { latch };
                union_into(&mut exit, &frame.breaks);
                return exit;
            }
            head = next_head;
        }
    }
}

fn collect_defs(
    stmts: &[PreHirStmt],
    defs: &mut Vec<(String, DefSeed)>,
    all: &mut BTreeMap<String, BTreeSet<usize>>,
) {
    for stmt in stmts {
        collect_defs_stmt(stmt, defs, all);
    }
}

/// Number definitions in the same preorder [`ReachingWalk`] uses: `For`
/// visits `init`, then `body`, then `update`.
fn collect_defs_stmt(
    stmt: &PreHirStmt,
    defs: &mut Vec<(String, DefSeed)>,
    all: &mut BTreeMap<String, BTreeSet<usize>>,
) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            let seed = match seed_for_rhs(rhs) {
                Some(source) => DefSeed::Copy {
                    source,
                    reaching: Vec::new(),
                },
                None => DefSeed::Typed(typed_seed(rhs)),
            };
            all.entry(name.clone()).or_default().insert(defs.len());
            defs.push((name.clone(), seed));
        }
        PreHirStmt::Return(Some(rhs), _) => {
            // Numbered but not a binding: kept out of `all`.
            if let Some(source) = seed_for_rhs(rhs) {
                defs.push((
                    RETURN_SITE.to_owned(),
                    DefSeed::Copy {
                        source,
                        reaching: Vec::new(),
                    },
                ));
            }
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => collect_defs(body, defs, all),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_defs(then_body, defs, all);
            collect_defs(else_body, defs, all);
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                collect_defs_stmt(init, defs, all);
            }
            collect_defs(body, defs, all);
            if let Some(update) = update {
                collect_defs_stmt(update, defs, all);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_defs(&case.body, defs, all);
            }
            collect_defs(default, defs, all);
        }
        _ => {}
    }
}

/// Definition-scoped type evidence for every name assigned in a function.
#[derive(Debug, Clone, Default)]
pub(crate) struct DefScopedTypes {
    /// Join of the definitions of each assigned name.
    bindings: BTreeMap<String, TypeLattice>,
    /// Number of definitions of each assigned name.
    definition_counts: BTreeMap<String, usize>,
    /// Why each conflicting name conflicts.
    conflicts: BTreeMap<String, TypeConflict>,
    /// The definitions reaching each `return x` (see [`for_each_copy_return`]
    /// for which returns, in which order).
    return_sites: Vec<TypeLattice>,
    /// The reaching walk or the solver hit its bound; nothing here may be
    /// published as a type.
    pub(crate) exhausted: bool,
}

impl DefScopedTypes {
    pub(crate) fn binding(&self, name: &str) -> &TypeLattice {
        static BOTTOM: TypeLattice = TypeLattice::Bottom;
        self.bindings.get(name).unwrap_or(&BOTTOM)
    }

    pub(crate) fn conflict(&self, name: &str) -> Option<TypeConflict> {
        self.conflicts.get(name).copied()
    }

    pub(crate) fn definition_count(&self, name: &str) -> usize {
        self.definition_counts.get(name).copied().unwrap_or(0)
    }

    pub(crate) fn bindings(&self) -> impl Iterator<Item = (&String, &TypeLattice)> {
        self.bindings.iter()
    }

    /// The join of the definitions that reach each return that copies a
    /// variable, in the order [`for_each_copy_return`] visits them. Empty
    /// when the analysis is exhausted.
    pub(crate) fn return_sites(&self) -> &[TypeLattice] {
        &self.return_sites
    }
}

/// Visit the returns that [`DefScopedTypes::return_sites`] indexes (those
/// whose value is a copy of a variable), in the same order.
pub(crate) fn for_each_copy_return(stmts: &[PreHirStmt], f: &mut impl FnMut(&PreHirStmt)) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Return(Some(rhs), _) if seed_for_rhs(rhs).is_some() => f(stmt),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => for_each_copy_return(body, f),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                for_each_copy_return(then_body, f);
                for_each_copy_return(else_body, f);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    for_each_copy_return(std::slice::from_ref(init.as_ref()), f);
                }
                for_each_copy_return(body, f);
                if let Some(update) = update {
                    for_each_copy_return(std::slice::from_ref(update.as_ref()), f);
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    for_each_copy_return(&case.body, f);
                }
                for_each_copy_return(default, f);
            }
            _ => {}
        }
    }
}

/// [`solve_def_scoped_types_with_budget`] with the default statement budget.
pub(crate) fn solve_def_scoped_types(
    body: &[PreHirStmt],
    is_64bit: bool,
    fixed_types: &HashMap<String, NirType>,
) -> DefScopedTypes {
    solve_def_scoped_types_with_budget(body, is_64bit, fixed_types, STATEMENT_VISIT_BUDGET)
}

/// Solve definition-scoped type evidence for `body`.
///
/// `fixed_types` holds bindings whose type is already decided (declared by
/// the user/debug info, by the ABI, or by an earlier pass); a copy from one
/// of them reads that type rather than its definitions, because the C
/// variable can only hold values of its declared type.
fn solve_def_scoped_types_with_budget(
    body: &[PreHirStmt],
    is_64bit: bool,
    fixed_types: &HashMap<String, NirType>,
    visit_budget: usize,
) -> DefScopedTypes {
    let pointer_bits = if is_64bit { 64 } else { 32 };
    let mut defs = Vec::new();
    let mut all_defs = BTreeMap::new();
    collect_defs(body, &mut defs, &mut all_defs);

    let mut walk = ReachingWalk::new(&all_defs, defs, visit_budget);
    walk.stmts(body, Some(BTreeMap::new()));
    debug_assert!(walk.exhausted || walk.cursor == walk.defs.len());
    if walk.exhausted || walk.cursor != walk.defs.len() {
        return DefScopedTypes {
            exhausted: true,
            ..Default::default()
        };
    }
    let ReachingWalk { defs, .. } = walk;

    // dependents[r] = copy definitions that read definition r.
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); defs.len()];
    let mut values: Vec<TypeLattice> = Vec::with_capacity(defs.len());
    let mut worklist: BTreeSet<usize> = BTreeSet::new();
    for (id, (_, seed)) in defs.iter().enumerate() {
        match seed {
            DefSeed::Typed(value) => values.push(value.clone()),
            DefSeed::Copy { source, reaching } => match fixed_types.get(source.as_str()) {
                Some(ty) => values.push(TypeLattice::Exact(ty.clone())),
                None => {
                    values.push(TypeLattice::Bottom);
                    for reached in reaching {
                        dependents[*reached].push(id);
                    }
                    worklist.insert(id);
                }
            },
        }
    }

    let budget = LATTICE_HEIGHT.saturating_mul(defs.len().max(1));
    let mut updates = 0usize;
    while let Some(id) = worklist.pop_first() {
        let DefSeed::Copy { source, reaching } = &defs[id].1 else {
            continue;
        };
        if fixed_types.contains_key(source.as_str()) {
            continue;
        }
        let mut next = values[id].clone();
        for reached in reaching {
            next = join(&next, &values[*reached], pointer_bits);
        }
        if next != values[id] {
            updates += 1;
            if updates > budget {
                return DefScopedTypes {
                    exhausted: true,
                    ..Default::default()
                };
            }
            values[id] = next;
            worklist.extend(dependents[id].iter().copied());
        }
    }

    let mut bindings = BTreeMap::new();
    let mut definition_counts = BTreeMap::new();
    let mut conflicts = BTreeMap::new();
    for (name, ids) in &all_defs {
        let mut joined = TypeLattice::Bottom;
        for id in ids {
            joined = join(&joined, &values[*id], pointer_bits);
        }
        if joined == TypeLattice::Conflict {
            // A copy that merges conflicting reaching values is classified
            // by those values (one level), not reported as inherited.
            let mut own: Vec<&TypeLattice> = Vec::new();
            for id in ids {
                match (&values[*id], &defs[*id].1) {
                    (TypeLattice::Conflict, DefSeed::Copy { source, reaching })
                        if !fixed_types.contains_key(source.as_str()) =>
                    {
                        own.extend(reaching.iter().map(|reached| &values[*reached]));
                    }
                    (value, _) => own.push(value),
                }
            }
            conflicts.insert(name.clone(), classify_conflict(&own, pointer_bits));
        }
        bindings.insert(name.clone(), joined);
        definition_counts.insert(name.clone(), ids.len());
    }
    let return_sites = defs
        .iter()
        .zip(&values)
        .filter(|((name, _), _)| name == RETURN_SITE)
        .map(|(_, value)| value.clone())
        .collect();
    DefScopedTypes {
        bindings,
        definition_counts,
        conflicts,
        return_sites,
        exhausted: false,
    }
}

/// How the definitions of one binding agree on a type: the agent-facing view
/// of [`DefScopedTypes`], exported in the decompile JSON (`variables[]
/// .type_evidence`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingTypeEvidence {
    /// Assignments to the binding in the body.
    pub definitions: usize,
    /// `exact` (the definitions agree), `null_or_integer` (only integer zero
    /// constants), `mixed_pointee` (pointers to different known types),
    /// `mixed_signedness` (integers of one width, both signednesses),
    /// `conflict`, or `no_evidence` (no definition carries a type).
    pub agreement: &'static str,
    /// The joined type when the definitions agree.
    pub joined_type: Option<NirType>,
    /// Why the definitions conflict: `pointer_integer`, `width`, `class`, or
    /// `inherited` (a copied value already conflicts).
    pub conflict: Option<&'static str>,
}

/// Definition-scoped type evidence for every name assigned in `body`.
///
/// `declared` lists bindings whose type is decided; a copy from one reads
/// that type. Empty when the analysis hits its bound: nothing is published
/// then rather than a partial answer.
pub fn binding_type_evidence(
    body: &[PreHirStmt],
    is_64bit: bool,
    declared: &[(String, NirType)],
) -> BTreeMap<String, BindingTypeEvidence> {
    let fixed: HashMap<String, NirType> = declared
        .iter()
        .filter(|(_, ty)| *ty != NirType::Unknown)
        .cloned()
        .collect();
    let solved = solve_def_scoped_types(body, is_64bit, &fixed);
    if solved.exhausted {
        return BTreeMap::new();
    }
    solved
        .bindings()
        .map(|(name, value)| {
            let agreement = match value {
                TypeLattice::Bottom => "no_evidence",
                TypeLattice::Zero(_) => "null_or_integer",
                TypeLattice::Exact(_) => "exact",
                TypeLattice::PointerMixed => "mixed_pointee",
                TypeLattice::SignMixed(_) => "mixed_signedness",
                TypeLattice::Conflict => "conflict",
            };
            (
                name.clone(),
                BindingTypeEvidence {
                    definitions: solved.definition_count(name),
                    agreement,
                    joined_type: value.resolved_type(),
                    conflict: solved.conflict(name).map(TypeConflict::as_str),
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
