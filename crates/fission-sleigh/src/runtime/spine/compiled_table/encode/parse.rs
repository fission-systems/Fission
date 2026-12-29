//! Matching a request against constructor display pieces, giving the
//! constructor trees that would print it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use crate::compiler::{
    CompiledDisplayOperandKind as Kind, CompiledDisplayPiece as Piece,
    CompiledExecutableConstructor, CompiledFrontend, CompiledOperandSpec as Spec,
};
use crate::runtime::ConstructorKey;

use super::super::walker::MAX_PARSE_DEPTH;
use super::syntax::Tokens;

/// The deepest subtable nesting followed: the decoder's own limit. ARM's
/// register lists alone nest sixteen tables.
const MAX_DEPTH: usize = MAX_PARSE_DEPTH;
/// Alternatives kept for one constructor or operand.
const MAX_PARTIALS: usize = 64;
/// Constructors tried for a subtable the display does not print.
const MAX_UNPRINTED: usize = 8;

/// A constructor and what its operands must be.
#[derive(Debug, Clone)]
pub(super) struct Node {
    pub(super) key: ConstructorKey,
    pub(super) goals: Vec<Goal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Goal {
    /// The display does not constrain the operand.
    Unprinted,
    /// The operand's value (for a register list, its selector) is one of
    /// these. `operand` is the request operand it was read from, if it was not
    /// written out.
    OneOf {
        values: Vec<i64>,
        operand: Option<usize>,
    },
    /// The subtable constructor the operand selects.
    Table(Box<Node>),
}

impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.goals == other.goals
    }
}

impl Eq for Node {}

/// Goals found so far, and how far into the request they read.
type Partial = (Vec<Option<Goal>>, usize);

pub(super) struct Parser<'a, 't> {
    compiled: &'a CompiledFrontend,
    /// Each table's reachable constructors, shortest first.
    orders: &'a BTreeMap<String, Vec<usize>>,
    tokens: &'a Tokens<'t>,
    // A table that prints the root table again (Hexagon's duplex form) is
    // reached from every parent branch: worked out each time, that is
    // exponential in the depth.
    /// (table, position, depth) -> how the table can print there.
    printed: RefCell<BTreeMap<(&'a str, usize, usize), Rc<Vec<(Node, usize)>>>>,
    /// (table, depth) -> the trees for a table that is not printed.
    silent: RefCell<BTreeMap<(&'a str, usize), Rc<Vec<Node>>>>,
}

impl<'a, 't> Parser<'a, 't> {
    pub(super) fn new(
        compiled: &'a CompiledFrontend,
        orders: &'a BTreeMap<String, Vec<usize>>,
        tokens: &'a Tokens<'t>,
    ) -> Self {
        Self {
            compiled,
            orders,
            tokens,
            printed: RefCell::default(),
            silent: RefCell::default(),
        }
    }

    fn constructor(
        &self,
        table: &str,
        index: usize,
    ) -> Option<&'a Arc<CompiledExecutableConstructor>> {
        let table = self.compiled.subtables.get(table)?;
        table.constructors.get(index).ok().flatten()
    }

    fn order(&self, table: &str) -> &'a [usize] {
        self.orders.get(table).map_or(&[], Vec::as_slice)
    }

    /// The trees for a root constructor that print the whole request, and
    /// whether the request's mnemonic was at least this constructor's.
    pub(super) fn root(&self, table: &'a str, index: usize) -> (Vec<Node>, bool) {
        let Some(ctor) = self.constructor(table, index) else {
            return (Vec::new(), false);
        };
        let pieces = &ctor.display_template.pieces;
        let split = ctor
            .display_template
            .first_whitespace
            .unwrap_or(pieces.len())
            .min(pieces.len());
        let start = vec![(vec![None; ctor.constructor_template.handles.len()], 0)];
        let mut frontier = if pieces.is_empty() {
            start
                .into_iter()
                .filter_map(|(goals, at)| Some((goals, self.tokens.literal(at, &ctor.mnemonic)?)))
                .collect()
        } else {
            self.pieces(ctor, &pieces[..split], start, 0)
        };
        frontier.retain_mut(|(_, at)| match self.tokens.boundary(*at) {
            Some(after) => {
                *at = after;
                true
            }
            None => false,
        });
        let mnemonic_matched = !frontier.is_empty();
        let body = pieces.get(split + 1..).unwrap_or(&[]);
        let mut nodes = Vec::new();
        for partial in self.pieces(ctor, body, frontier, 0) {
            if partial.1 == self.tokens.len() {
                nodes.extend(self.finish(ctor, table, index, partial.0, 0));
            }
        }
        nodes.truncate(MAX_PARTIALS);
        (nodes, mnemonic_matched)
    }

    /// The ways a subtable constructor prints at `at`.
    fn display(&self, table: &'a str, index: usize, at: usize, depth: usize) -> Vec<(Node, usize)> {
        let Some(ctor) = self.constructor(table, index) else {
            return Vec::new();
        };
        let start = vec![(vec![None; ctor.constructor_template.handles.len()], at)];
        let frontier = match ctor.display_template.flowthru_operand_index {
            // The child's text stands for this constructor's.
            Some(child) => self.pieces(ctor, &[Piece::OperandRef(child)], start, depth),
            None => self.pieces(ctor, &ctor.display_template.pieces, start, depth),
        };
        let mut out = Vec::new();
        for (goals, at) in frontier {
            for node in self.finish(ctor, table, index, goals, depth) {
                out.push((node, at));
            }
        }
        out.truncate(MAX_PARTIALS);
        out
    }

    /// The ways any constructor of `table` prints at `at`.
    fn subtable(&self, table: &'a str, at: usize, depth: usize) -> Rc<Vec<(Node, usize)>> {
        let key = (table, at, depth);
        if let Some(known) = self.printed.borrow().get(&key) {
            return known.clone();
        }
        let mut out = Vec::new();
        for &child in self.order(table) {
            out.extend(self.display(table, child, at, depth));
            if out.len() >= MAX_PARTIALS {
                break;
            }
        }
        let out = Rc::new(out);
        self.printed.borrow_mut().insert(key, out.clone());
        out
    }

    /// Carry each partial match through `pieces`.
    fn pieces(
        &self,
        ctor: &'a CompiledExecutableConstructor,
        pieces: &[Piece],
        mut frontier: Vec<Partial>,
        depth: usize,
    ) -> Vec<Partial> {
        for piece in pieces {
            let mut next = Vec::new();
            for (goals, at) in frontier {
                match piece {
                    Piece::Literal(text) => {
                        if let Some(after) = self.tokens.literal(at, text) {
                            next.push((goals, after));
                        }
                    }
                    Piece::OperandRef(operand) => {
                        for (goal, after) in self.operand(ctor, *operand, at, depth) {
                            let mut goals = goals.clone();
                            let Some(slot) = goals.get_mut(*operand) else {
                                continue;
                            };
                            // Printed twice, it must say the same both times.
                            if slot.as_ref().is_some_and(|known| *known != goal) {
                                continue;
                            }
                            *slot = Some(goal);
                            next.push((goals, after));
                        }
                    }
                }
            }
            next.truncate(MAX_PARTIALS);
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
        frontier
    }

    /// The ways operand `index` of `ctor` can have printed what is at `at`.
    fn operand(
        &self,
        ctor: &'a CompiledExecutableConstructor,
        index: usize,
        at: usize,
        depth: usize,
    ) -> Vec<(Goal, usize)> {
        let Some(template) = ctor.constructor_template.handles.get(index) else {
            return Vec::new();
        };
        let names = match ctor.display_operands.get(index).map(|shown| &shown.kind) {
            Some(Kind::NameTable(names) | Kind::VarnodeList(names)) => Some(names),
            _ => None,
        };
        let operand = self.tokens.hole(at);
        // Selectors by where their name ends.
        let mut named: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
        match template.spec.as_ref() {
            Spec::SubtableEvaluation { table_name, .. } => {
                if depth >= MAX_DEPTH {
                    return Vec::new();
                }
                return self
                    .subtable(table_name, at, depth + 1)
                    .iter()
                    .map(|(node, after)| (Goal::Table(Box::new(node.clone())), *after))
                    .collect();
            }
            Spec::SlaFixedVarnode { varnode } => {
                return self
                    .tokens
                    .register(at, &varnode.name)
                    .map(|after| (Goal::Unprinted, after))
                    .into_iter()
                    .collect();
            }
            Spec::SlaVarnodeList { entries, .. }
            | Spec::SlaVarnodeListExpression { entries, .. } => {
                for (selector, entry) in entries.iter().enumerate() {
                    let Some(entry) = entry else { continue };
                    let name = names
                        .and_then(|names| names.get(selector))
                        .map_or(&*entry.name, String::as_str);
                    if let Some(after) = self.tokens.register(at, name) {
                        named.entry(after).or_default().push(selector as i64);
                    }
                }
            }
            Spec::SlaValueMap { values, .. } | Spec::SlaValueMapExpression { values, .. } => {
                if let Some((after, wanted)) = self.tokens.number(at) {
                    for (selector, value) in values.iter().enumerate() {
                        if *value as u64 == wanted as u64 {
                            named.entry(after).or_default().push(selector as i64);
                        }
                    }
                }
            }
            Spec::SlaTokenField { .. }
            | Spec::SlaPatternExpression { .. }
            | Spec::ContextFieldExtraction { .. } => {
                if let Some(names) = names {
                    for (value, name) in names.iter().enumerate() {
                        if name == "_" {
                            continue;
                        }
                        if let Some(after) = self.tokens.literal(at, name) {
                            named.entry(after).or_default().push(value as i64);
                        }
                    }
                } else if let Some((after, value)) = self.tokens.number(at) {
                    named.entry(after).or_default().push(value as i64);
                }
            }
        }
        named
            .into_iter()
            .map(|(after, values)| (Goal::OneOf { values, operand }, after))
            .collect()
    }

    /// Choose constructors for the subtables the display left out.
    fn finish(
        &self,
        ctor: &'a CompiledExecutableConstructor,
        table: &str,
        index: usize,
        goals: Vec<Option<Goal>>,
        depth: usize,
    ) -> Vec<Node> {
        let mut trees: Vec<Vec<Goal>> = vec![Vec::with_capacity(goals.len())];
        for (operand, goal) in goals.into_iter().enumerate() {
            let alternatives = match goal {
                Some(goal) => vec![goal],
                None => match ctor
                    .constructor_template
                    .handles
                    .get(operand)
                    .map(|template| template.spec.as_ref())
                {
                    Some(Spec::SubtableEvaluation { table_name, .. }) => self
                        .unprinted(table_name, depth + 1)
                        .iter()
                        .map(|node| Goal::Table(Box::new(node.clone())))
                        .collect(),
                    _ => vec![Goal::Unprinted],
                },
            };
            trees = trees
                .into_iter()
                .flat_map(|goals| {
                    alternatives.iter().map(move |goal| {
                        let mut goals = goals.clone();
                        goals.push(goal.clone());
                        goals
                    })
                })
                .take(MAX_PARTIALS)
                .collect();
        }
        trees
            .into_iter()
            .map(|goals| Node {
                key: ConstructorKey {
                    table: table.to_string(),
                    index,
                },
                goals,
            })
            .collect()
    }

    fn unprinted(&self, table: &'a str, depth: usize) -> Rc<Vec<Node>> {
        if depth > MAX_DEPTH {
            return Rc::default();
        }
        if let Some(known) = self.silent.borrow().get(&(table, depth)) {
            return known.clone();
        }
        let mut out = Vec::new();
        for &index in self.order(table).iter().take(MAX_UNPRINTED) {
            let Some(ctor) = self.constructor(table, index) else {
                continue;
            };
            let goals = vec![None; ctor.constructor_template.handles.len()];
            out.extend(self.finish(ctor, table, index, goals, depth));
            if out.len() >= MAX_UNPRINTED {
                break;
            }
        }
        out.truncate(MAX_UNPRINTED);
        let out = Rc::new(out);
        self.silent.borrow_mut().insert((table, depth), out.clone());
        out
    }
}
