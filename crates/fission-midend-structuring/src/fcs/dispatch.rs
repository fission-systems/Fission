//! Dispatch: the blocks that together choose one way by one value.
//!
//! A `switch` reaches the binary as a tree of comparisons of one value with
//! constants, as a jump table, or as a range check in front of a table. Each
//! block sends a set of values each way, so following the sets down the tree
//! gives the values that leave by each edge, and that is the `switch`
//! ([`find`]). Nothing about the order of the comparisons matters: a chain and
//! a search tree give the same table.
//!
//! A block below the first is dropped by this, so it must do nothing but
//! compare: what it computes may not be read by anything that stays
//! ([`Readers::is_droppable`]). [`check_view`](super::check_view::check_view)
//! follows single values through the original blocks and compares where they
//! leave.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use fission_midend_core::ir::{NirType, StmtOrigin};
use fission_midend_prehir::util::expr_type;
use fission_midend_prehir::{
    PreHirBinaryOp as Op, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};
use rustc_hash::{FxHashMap, FxHashSet};

use super::cfg::{Cfg, Term};
use super::emit::CaseTable;
use super::view::{EdgeReturns, HostTables, HostTerm};
use crate::guarded_tail_pure::{
    count_var_reads_expr, for_each_expr_var_name, for_each_stmt_read_name, lvalue_var_names,
    replace_var_in_expr, stmt_reads_var,
};
use crate::helpers::only_computes;

/// The function as the host lowered it, before the view rewrites anything.
#[derive(Clone, Copy)]
pub struct Original<'a> {
    pub cfg: &'a Cfg,
    pub tables: &'a HostTables,
    pub own: &'a EdgeReturns,
    /// Blocks that store nothing and call nothing: what they assign can be read
    /// by name only.
    pub computes_only: &'a [bool],
    pub widths: &'a Widths,
}

/// How many bits the host declares the variables to have. Nothing else says how
/// wide a name is: a constant it is compared with, a cast of it or a sum may be
/// of a part of it.
pub type Widths = HashMap<String, u32>;

fn term_reads(term: Option<&HostTerm>, name: &str) -> bool {
    match term {
        Some(HostTerm::Cond(expr, _) | HostTerm::Switch(expr, _)) => {
            count_var_reads_expr(expr, name) > 0
        }
        Some(HostTerm::Ret(value, _)) => value
            .as_ref()
            .is_some_and(|value| count_var_reads_expr(value, name) > 0),
        Some(HostTerm::Leave(stmt)) => stmt_reads_var(stmt, name),
        Some(HostTerm::Open {
            target, otherwise, ..
        }) => count_var_reads_expr(target, name) > 0 || stmt_reads_var(otherwise, name),
        None => false,
    }
}

/// The variable a statement assigns, and the value, when it does nothing else.
pub(super) fn computed(stmt: &PreHirStmt) -> Option<(&str, &PreHirExpr)> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if only_computes(rhs) => Some((name, rhs)),
        _ => None,
    }
}

impl<'a> Original<'a> {
    /// The names of `names` that nothing in block `b` settles: `None` when the
    /// block reads one before writing it.
    fn unwritten_after(&self, b: usize, mut names: Vec<&'a str>) -> Option<Vec<&'a str>> {
        walked();
        for stmt in &self.tables.bodies[b] {
            if names.iter().any(|name| stmt_reads_var(stmt, name)) {
                return None;
            }
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(written),
                ..
            } = stmt
            {
                names.retain(|name| name != written);
            }
        }
        let read = |name: &&str| term_reads(self.tables.terms[b].as_ref(), name);
        (!names.iter().any(read)).then_some(names)
    }

    /// Whether some way out of block `b` reads one of `names` before writing it.
    /// A block is followed once for each name, so this ends on a cycle too.
    pub(super) fn is_read_after(&self, b: usize, names: Vec<&'a str>) -> bool {
        // The names each block walked was followed for.
        let mut asked: HashMap<usize, Vec<&str>> = HashMap::new();
        let mut work = vec![(b, names)];
        while let Some((from, names)) = work.pop() {
            for to in self.cfg.term(from).targets() {
                // A `return` of its own belongs to the edge, not to the block.
                if let Some(leaf) = self.own.get(&(from, to)) {
                    if names.iter().any(|name| term_reads(Some(leaf), name)) {
                        return true;
                    }
                    continue;
                }
                let known = asked.entry(to).or_default();
                let new = |name: &&&str| !known.contains(name);
                let fresh: Vec<&str> = names.iter().filter(new).copied().collect();
                known.extend(&fresh);
                match self.unwritten_after(to, fresh) {
                    None => return true,
                    Some(left) if left.is_empty() => {}
                    Some(left) => work.push((to, left)),
                }
            }
        }
        false
    }

    /// Where the edge `(from, to)` goes: into the block, or out of the function
    /// by a `return` of its own.
    fn way(&self, (from, to): (usize, usize)) -> Way<'a> {
        Way {
            block: to,
            leaf: self.own.get(&(from, to)),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many blocks the walks for reads have gone into, forward and back.
    static WALKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count a block that a walk for reads goes into, for the test that bounds it.
fn walked() {
    #[cfg(test)]
    WALKED.set(WALKED.get() + 1);
}

/// The names that `stmt` reads, if it is of a kind whose reads are listed here:
/// at least those of which [`stmt_reads_var`] says so.
fn names_read<'a>(stmt: &'a PreHirStmt, visit: &mut impl FnMut(&'a str)) -> Option<()> {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_var_names(lhs).into_iter().for_each(&mut *visit);
            for_each_expr_var_name(rhs, visit);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            for_each_expr_var_name(expr, visit);
        }
        PreHirStmt::Return(None, _) => {}
        _ => return None,
    }
    Some(())
}

/// [`names_read`] of a statement that leaves the function, which may be a
/// block of them.
fn names_read_on_leaving<'a>(stmt: &'a PreHirStmt, visit: &mut impl FnMut(&'a str)) -> Option<()> {
    match stmt {
        PreHirStmt::Block(list) => list.iter().try_for_each(|stmt| names_read(stmt, visit)),
        stmt => names_read(stmt, visit),
    }
}

/// The same for a terminator and [`term_reads`].
fn names_read_by<'a>(term: &'a HostTerm, visit: &mut impl FnMut(&'a str)) -> Option<()> {
    match term {
        HostTerm::Cond(expr, _) | HostTerm::Switch(expr, _) | HostTerm::Ret(Some(expr), _) => {
            for_each_expr_var_name(expr, visit);
        }
        HostTerm::Ret(None, _) => {}
        HostTerm::Leave(stmt) => names_read_on_leaving(stmt, visit)?,
        HostTerm::Open {
            target, otherwise, ..
        } => {
            for_each_expr_var_name(target, visit);
            names_read_on_leaving(otherwise, visit)?;
        }
    }
    Some(())
}

/// Whether what a block computes is read elsewhere, asked for many blocks: the
/// checker's answer, by [`Original::is_read_after`]. The View has its own
/// ([`ReadAfter`]).
pub(super) struct Readers<'a> {
    from: Original<'a>,
    /// Every name that some block reads before it writes it, or that a `return`
    /// of an edge reads. No other name is read after any block. `None` when
    /// some statement's reads are not listed. Found when the first block with
    /// names is asked about.
    read: OnceCell<Option<HashSet<&'a str>>>,
}

impl<'a> Readers<'a> {
    pub(super) fn new(from: Original<'a>) -> Readers<'a> {
        let read = OnceCell::new();
        Readers { from, read }
    }

    fn names(from: Original<'a>) -> Option<HashSet<&'a str>> {
        let mut read = HashSet::new();
        for leaf in from.own.values() {
            names_read_by(leaf, &mut |name| {
                read.insert(name);
            })?;
        }
        for (body, term) in from.tables.bodies.iter().zip(&from.tables.terms) {
            let mut written = HashSet::new();
            for stmt in body {
                names_read(stmt, &mut |name| {
                    if !written.contains(name) {
                        read.insert(name);
                    }
                })?;
                if let PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } = stmt
                {
                    written.insert(name.as_str());
                }
            }
            if let Some(term) = term {
                names_read_by(term, &mut |name| {
                    if !written.contains(name) {
                        read.insert(name);
                    }
                })?;
            }
        }
        Some(read)
    }

    /// Whether leaving out the statements of block `b` changes nothing.
    pub(super) fn is_droppable(&self, b: usize) -> bool {
        let body = &self.from.tables.bodies[b];
        let names: Option<Vec<&str>> = body.iter().map(|s| Some(computed(s)?.0)).collect();
        let Some(mut names) = names else {
            return false;
        };
        if names.is_empty() {
            return true;
        }
        if let Some(read) = self.read.get_or_init(|| Readers::names(self.from)) {
            names.retain(|name| read.contains(name));
        }
        self.from.computes_only[b] && !self.from.is_read_after(b, names)
    }
}

/// Whether a name is read after a block, as the View asks it for the blocks it
/// would drop.
///
/// [`Original::is_read_after`] walks forward from the block until every name is
/// written again. A name that nothing writes again takes it over all that the
/// block can reach, and in a loop that is the loop, once for each block asked
/// about. This walks back from the places that read a name, only as far as a
/// question needs, and goes on from there at the next one: a block is looked at
/// once for each name, however many are asked about.
struct ReadAfter<'a> {
    from: Original<'a>,
    /// Found when the first name is asked for.
    places: OnceCell<Places<'a>>,
    /// The walk for each name asked for.
    walks: RefCell<FxHashMap<&'a str, Walk>>,
}

/// The walk back for one name.
#[derive(Default)]
struct Walk {
    /// The blocks after which the name is still read, of those found so far.
    found: FxHashSet<usize>,
    /// Those of them whose predecessors are yet to be looked at, nearest first.
    open: VecDeque<usize>,
}

impl Walk {
    fn add(&mut self, blocks: impl Iterator<Item = usize>) {
        for b in blocks {
            if self.found.insert(b) {
                self.open.push_back(b);
            }
        }
    }
}

/// Where the names of a function are read and written.
struct Places<'a> {
    /// The blocks that read a name before they write it.
    reading: FxHashMap<&'a str, Vec<usize>>,
    /// The blocks with a way out whose own `return` reads a name.
    returning: FxHashMap<&'a str, Vec<usize>>,
    /// The names each block assigns.
    written: Vec<FxHashSet<&'a str>>,
}

/// Add `b` to a list that blocks are added to in ascending order.
fn push_new(list: &mut Vec<usize>, b: usize) {
    if list.last() != Some(&b) {
        list.push(b);
    }
}

/// Every name [`term_reads`] says `term` reads.
fn term_read_names<'a>(term: &'a HostTerm, visit: &mut impl FnMut(&'a str)) {
    match term {
        HostTerm::Cond(expr, _) | HostTerm::Switch(expr, _) | HostTerm::Ret(Some(expr), _) => {
            for_each_expr_var_name(expr, visit);
        }
        HostTerm::Ret(None, _) => {}
        HostTerm::Leave(stmt) => for_each_stmt_read_name(stmt, visit),
        HostTerm::Open {
            target, otherwise, ..
        } => {
            for_each_expr_var_name(target, visit);
            for_each_stmt_read_name(otherwise, visit);
        }
    }
}

impl<'a> Places<'a> {
    fn of(from: Original<'a>) -> Places<'a> {
        let mut reading: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        let mut returning: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (&(p, _), leaf) in from.own {
            term_read_names(leaf, &mut |name| {
                push_new(returning.entry(name).or_default(), p);
            });
        }
        let blocks = from.tables.bodies.iter().zip(&from.tables.terms);
        let mut written = Vec::with_capacity(from.cfg.n());
        for (b, (body, term)) in blocks.enumerate() {
            let mut assigned = FxHashSet::default();
            for stmt in body {
                for_each_stmt_read_name(stmt, &mut |name| {
                    if !assigned.contains(name) {
                        push_new(reading.entry(name).or_default(), b);
                    }
                });
                if let PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } = stmt
                {
                    assigned.insert(name.as_str());
                }
            }
            if let Some(term) = term {
                term_read_names(term, &mut |name| {
                    if !assigned.contains(name) {
                        push_new(reading.entry(name).or_default(), b);
                    }
                });
            }
            written.push(assigned);
        }
        Places {
            reading,
            returning,
            written,
        }
    }
}

impl<'a> ReadAfter<'a> {
    fn new(from: Original<'a>) -> ReadAfter<'a> {
        ReadAfter {
            from,
            places: OnceCell::new(),
            walks: RefCell::default(),
        }
    }

    /// Whether some way out of block `b` reads `name` before writing it.
    fn is_read_after(&self, b: usize, name: &'a str) -> bool {
        let places = self.places.get_or_init(|| Places::of(self.from));
        let mut walks = self.walks.borrow_mut();
        let walk = walks.entry(name).or_insert_with(|| {
            let mut walk = Walk::default();
            let reading = places.reading.get(name).into_iter().flatten();
            walk.add(reading.flat_map(|&b| self.entering(b)));
            let returning = places.returning.get(name).into_iter().flatten();
            walk.add(returning.copied());
            walk
        });
        while !walk.found.contains(&b) {
            let Some(p) = walk.open.pop_front() else {
                return false;
            };
            walked();
            // Read after `p` is read from the start of `p` too, unless `p`
            // writes the name; one that reads it first was added at the start.
            if !places.written[p].contains(name) {
                walk.add(self.entering(p));
            }
        }
        true
    }

    /// The blocks with an edge that enters `b`: one with a `return` of its own
    /// does not.
    fn entering(&self, b: usize) -> impl Iterator<Item = usize> {
        let Original { cfg, own, .. } = self.from;
        let preds = cfg.pred(b).iter().copied();
        preds.filter(move |&p| !own.contains_key(&(p, b)))
    }

    /// Whether leaving out the statements of block `b` changes nothing: what
    /// [`Readers::is_droppable`] answers for the checker.
    fn is_droppable(&self, b: usize) -> bool {
        let body = &self.from.tables.bodies[b];
        let names: Option<Vec<&str>> = body.iter().map(|s| Some(computed(s)?.0)).collect();
        names.is_some_and(|names| {
            let is_read = |name| self.is_read_after(b, name);
            names.is_empty() || self.from.computes_only[b] && !names.into_iter().any(is_read)
        })
    }
}

/// Where an edge goes. Two edges with equal ways can share a `case`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Way<'a> {
    pub block: usize,
    pub leaf: Option<&'a HostTerm>,
}

// ---- sets of values --------------------------------------------------------

/// Values of a `bits`-wide selector as sorted, disjoint, inclusive ranges.
#[derive(Clone, Debug, PartialEq)]
struct Values {
    max: u64,
    ranges: Vec<(u64, u64)>,
}

impl Values {
    fn all(bits: u32) -> Values {
        let max = u64::MAX >> (64 - bits);
        Values {
            max,
            ranges: vec![(0, max)],
        }
    }

    fn none(bits: u32) -> Values {
        Values::all(bits).complement()
    }

    /// `len` values from `start` on, going round at the top.
    fn round(bits: u32, start: u64, len: u64) -> Values {
        let max = Values::all(bits).max;
        let start = start & max;
        let ranges = match len {
            0 => Vec::new(),
            _ if len - 1 <= max - start => vec![(start, start + (len - 1))],
            _ => vec![(0, len - 2 - (max - start)), (start, max)],
        };
        Values { max, ranges }
    }

    /// All values in `ranges`, which may overlap and come in any order.
    fn union(bits: u32, mut ranges: Vec<(u64, u64)>) -> Values {
        ranges.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (low, high) in ranges {
            match joined.last_mut() {
                Some((_, end)) if low <= end.saturating_add(1) => *end = high.max(*end),
                _ => joined.push((low, high)),
            }
        }
        Values {
            max: Values::all(bits).max,
            ranges: joined,
        }
    }

    fn complement(&self) -> Values {
        let mut ranges = Vec::new();
        let mut next = Some(0);
        for &(low, high) in &self.ranges {
            if let Some(from) = next.filter(|&from| from < low) {
                ranges.push((from, low - 1));
            }
            next = high.checked_add(1).filter(|&n| n <= self.max);
        }
        ranges.extend(next.map(|from| (from, self.max)));
        Values {
            max: self.max,
            ranges,
        }
    }

    fn and(&self, other: &Values) -> Values {
        let (few, many) = match self.ranges.len() <= other.ranges.len() {
            true => (&self.ranges, &other.ranges),
            false => (&other.ranges, &self.ranges),
        };
        let mut ranges = Vec::new();
        for &(low, high) in few {
            let first = many.partition_point(|&(_, end)| end < low);
            let met = many[first..]
                .iter()
                .take_while(|&&(start, _)| start <= high);
            ranges.extend(met.map(|&(start, end)| (start.max(low), end.min(high))));
        }
        Values {
            max: self.max,
            ranges,
        }
    }

    fn or(&self, other: &Values) -> Values {
        self.complement().and(&other.complement()).complement()
    }

    fn contains(&self, value: u64) -> bool {
        let at = self.ranges.partition_point(|&(_, high)| high < value);
        self.ranges.get(at).is_some_and(|&(low, _)| low <= value)
    }

    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn len(&self) -> u128 {
        let sizes = self.ranges.iter().map(|(low, high)| high - low);
        sizes.map(|size| u128::from(size) + 1).sum()
    }

    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.ranges.iter().flat_map(|&(low, high)| low..=high)
    }
}

// ---- one comparison --------------------------------------------------------

fn int_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } if (1..=64).contains(bits) => Some(*bits),
        _ => None,
    }
}

/// `expr` as a `bits`-wide value, written one way: the cast that makes it so
/// wide is unsigned, and there only when the width is not known without it.
/// Widening a value first does not change its low bits.
fn normal(expr: &PreHirExpr, bits: u32) -> PreHirExpr {
    let mut inner = expr;
    while let PreHirExpr::Cast { ty, expr } = inner
        && int_bits(ty).is_some_and(|wide| wide >= bits)
    {
        inner = expr;
    }
    let is_wide_enough = int_bits(&expr_type(inner)) == Some(bits);
    if is_wide_enough || std::ptr::eq(inner, expr) {
        return inner.clone();
    }
    PreHirExpr::Cast {
        ty: NirType::Int {
            bits,
            signed: false,
        },
        expr: Box::new(inner.clone()),
    }
}

/// The variable in `(uint)x`, and any other value as it is. A name compared
/// with a constant is as wide as the constant, whose width is the
/// instruction's, so `x == 2` and `(int)x < 2` test one value.
fn bare(base: &PreHirExpr) -> &PreHirExpr {
    match base {
        PreHirExpr::Cast { expr, .. } if matches!(**expr, PreHirExpr::Var(_)) => expr,
        _ => base,
    }
}

/// `expr` as `base + offset`, `bits` wide. A sum of fewer bits goes round
/// before that, so it is a base.
fn affine(expr: &PreHirExpr, bits: u32) -> (PreHirExpr, u64) {
    let expr = normal(expr, bits);
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = &expr
        && int_bits(ty).is_none_or(|own| own >= bits)
        && let PreHirExpr::Const(value, _) = **rhs
    {
        let offset = match op {
            Op::Add => value as u64,
            Op::Sub => (value as u64).wrapping_neg(),
            _ => return (expr, 0),
        };
        let (base, more) = affine(lhs, bits);
        return (base, offset.wrapping_add(more));
    }
    (expr, 0)
}

/// `cond` holds exactly when the `bits`-wide value `base` is in `holds`.
#[derive(Clone, Debug)]
struct Test {
    base: PreHirExpr,
    bits: u32,
    holds: Values,
}

impl Test {
    fn not(mut self) -> Test {
        self.holds = self.holds.complement();
        self
    }

    /// Whether this tests the value `other` does. The two then share the
    /// spelling that states the width, if one of them does.
    fn agrees_on(&self, (base, bits): (&mut PreHirExpr, u32)) -> bool {
        let same = self.bits == bits && bare(&self.base) == bare(base);
        if same && matches!(self.base, PreHirExpr::Cast { .. }) {
            base.clone_from(&self.base);
        }
        same
    }

    fn with(mut self, other: Test, join: fn(&Values, &Values) -> Values) -> Option<Test> {
        if !other.agrees_on((&mut self.base, self.bits)) {
            return None;
        }
        self.holds = join(&self.holds, &other.holds);
        Some(self)
    }
}

/// A constant, with the type it is compared as: `(int)2` is `2`.
fn constant(expr: &PreHirExpr) -> Option<(i64, &NirType)> {
    match expr {
        PreHirExpr::Const(value, ty) => Some((*value, ty)),
        PreHirExpr::Cast { ty, expr } => {
            let (value, own) = constant(expr)?;
            (int_bits(ty).is_some() && int_bits(ty) == int_bits(own)).then_some((value, ty))
        }
        _ => None,
    }
}

/// `lhs op rhs` with the constant on the right.
fn constant_right<'e>(
    op: Op,
    lhs: &'e PreHirExpr,
    rhs: &'e PreHirExpr,
) -> Option<(Op, &'e PreHirExpr, i64, &'e NirType)> {
    if let Some((value, ty)) = constant(rhs) {
        return Some((op, lhs, value, ty));
    }
    let (value, ty) = constant(lhs)?;
    let mirrored = match op {
        Op::Eq | Op::Ne => op,
        Op::Lt => Op::Gt,
        Op::Le => Op::Ge,
        Op::Gt => Op::Lt,
        Op::Ge => Op::Le,
        Op::SLt => Op::SGt,
        Op::SLe => Op::SGe,
        Op::SGt => Op::SLt,
        Op::SGe => Op::SLe,
        _ => return None,
    };
    Some((mirrored, rhs, value, ty))
}

/// The `bits`-wide values `y` with `y op value`.
fn satisfying(op: Op, value: u64, bits: u32) -> Option<Values> {
    let value = value & Values::all(bits).max;
    let low = 1u64 << (bits - 1);
    Some(match op {
        Op::Eq => Values::round(bits, value, 1),
        Op::Ne => Values::round(bits, value, 1).complement(),
        Op::Lt => Values::round(bits, 0, value),
        Op::Ge => Values::round(bits, 0, value).complement(),
        Op::Gt => satisfying(Op::Le, value, bits)?.complement(),
        Op::Le => satisfying(Op::Lt, value, bits)?.or(&satisfying(Op::Eq, value, bits)?),
        // Below `value` in signed order: from the least one up to it.
        Op::SLt => Values::round(bits, low, value ^ low),
        Op::SGe => satisfying(Op::SLt, value, bits)?.complement(),
        Op::SLe => satisfying(Op::SLt, value, bits)?.or(&satisfying(Op::Eq, value, bits)?),
        Op::SGt => satisfying(Op::SLe, value, bits)?.complement(),
        _ => return None,
    })
}

/// Every range moved down by `offset`.
fn moved_down(values: &Values, bits: u32, offset: u64) -> Values {
    let parts = values.ranges.iter().map(|&(low, high)| {
        // A range of all values has 2^64 of them at the widest: it is itself.
        match (high - low).checked_add(1) {
            Some(len) => Values::round(bits, low.wrapping_sub(offset), len),
            None => Values::all(bits),
        }
    });
    parts.fold(Values::none(bits), |all, part| all.or(&part))
}

/// The bits of a constant's type, or of `tested` when it has none.
fn bits_compared(ty: &NirType, tested: &PreHirExpr, widths: &Widths) -> Option<u32> {
    match (ty, tested) {
        (NirType::Unknown, PreHirExpr::Var(name)) => widths.get(name).copied(),
        (NirType::Unknown, _) => int_bits(&expr_type(tested)),
        _ => int_bits(ty),
    }
}

/// Whether every variable that `expr` widens, cuts or adds to has the low `bits`
/// that are looked at. Under a cast to so many bits it need not: that is a value
/// of its own.
fn holds_the_bits(expr: &PreHirExpr, bits: u32, widths: &Widths) -> bool {
    match expr {
        PreHirExpr::Var(name) => widths.get(name).is_some_and(|&own| own >= bits),
        PreHirExpr::Cast { ty, expr } => {
            let is_own = matches!(**expr, PreHirExpr::Var(_)) && int_bits(ty) == Some(bits);
            is_own || holds_the_bits(expr, bits, widths)
        }
        PreHirExpr::Binary {
            op: Op::Add | Op::Sub,
            lhs,
            rhs,
            ..
        } if matches!(**rhs, PreHirExpr::Const(..)) => holds_the_bits(lhs, bits, widths),
        _ => true,
    }
}

/// `base`, the low `bits` of which are tested, spelled so that it has no more.
/// `None` when its width is not known.
fn spelled(base: PreHirExpr, bits: u32, widths: &Widths) -> Option<PreHirExpr> {
    let own = match &base {
        PreHirExpr::Var(name) => widths.get(name).copied(),
        _ => int_bits(&expr_type(&base)),
    };
    match own? {
        own if own == bits => Some(base),
        own if own > bits && matches!(base, PreHirExpr::Var(_)) => Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits,
                signed: false,
            },
            expr: Box::new(base),
        }),
        _ => None,
    }
}

/// A comparison of a value with a constant.
fn comparison(op: Op, sides: (&PreHirExpr, &PreHirExpr), widths: &Widths) -> Option<Test> {
    let (lhs, rhs) = sides;
    let (op, tested, value, ty) = constant_right(op, lhs, rhs)?;
    // `(x == 1) == 0`.
    if let (Op::Eq | Op::Ne, 0 | 1, Some(inner)) = (op, value, test_of(tested, widths)) {
        return Some(match (op == Op::Eq) == (value == 1) {
            true => inner,
            false => inner.not(),
        });
    }
    let bits = bits_compared(ty, tested, widths).filter(|bits| (1..=64).contains(bits))?;
    // A variable compared as it stands is compared whole.
    let own = match tested {
        PreHirExpr::Var(name) => Some(*widths.get(name)?),
        _ => int_bits(&expr_type(tested)),
    };
    if own.is_some_and(|own| own != bits) || !holds_the_bits(tested, bits, widths) {
        return None;
    }
    let (base, offset) = affine(tested, bits);
    let base = spelled(base, bits, widths)?;
    let holds = moved_down(&satisfying(op, value as u64, bits)?, bits, offset);
    Some(Test { base, bits, holds })
}

fn test_of(cond: &PreHirExpr, widths: &Widths) -> Option<Test> {
    match cond {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => Some(test_of(expr, widths)?.not()),
        PreHirExpr::Cast { expr, .. } => test_of(expr, widths),
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            let join = match op {
                Op::LogicalAnd | Op::And => Values::and,
                Op::LogicalOr | Op::Or => Values::or,
                _ => return comparison(*op, (lhs, rhs), widths),
            };
            test_of(lhs, widths)?.with(test_of(rhs, widths)?, join)
        }
        _ => None,
    }
}

// ---- what a block tests, in terms of what was there when it began ----------

/// Whether the variable `name` holds all of `value`, and no more, once that is
/// assigned: it is declared as wide, or `value` is the answer of a test.
fn is_kept(name: &str, value: &PreHirExpr, widths: &Widths) -> bool {
    let bits = match value {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            ..
        } => return true,
        PreHirExpr::Binary { op, .. } if !matches!(op, Op::Add | Op::Sub | Op::And | Op::Or) => {
            return matches!(expr_type(value), NirType::Bool) || is_comparison(*op);
        }
        PreHirExpr::Var(from) => widths.get(from).copied(),
        _ => int_bits(&expr_type(value)),
    };
    bits.is_some() && bits == widths.get(name).copied()
}

fn is_comparison(op: Op) -> bool {
    let orders = matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge);
    let signed = matches!(op, Op::SLt | Op::SLe | Op::SGt | Op::SGe);
    orders || signed || matches!(op, Op::Eq | Op::Ne | Op::LogicalAnd | Op::LogicalOr)
}

/// `expr`, read at the end of `body`, in terms of the names at its start.
fn before(expr: &PreHirExpr, body: &[PreHirStmt], widths: &Widths) -> Option<PreHirExpr> {
    let mut expr = expr.clone();
    for stmt in body.iter().rev() {
        let (name, value) = computed(stmt)?;
        if count_var_reads_expr(&expr, name) == 0 {
            continue;
        }
        if !is_kept(name, value, widths) {
            return None;
        }
        replace_var_in_expr(&mut expr, name, value);
    }
    Some(expr)
}

/// A condition that is a variable of its own, as the comparison `body` gave it,
/// if that still means the same at the end.
fn unfolded(cond: &PreHirExpr, body: &[PreHirStmt], widths: &Widths) -> PreHirExpr {
    let mut test = cond;
    while let PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } = test {
        test = expr;
    }
    let PreHirExpr::Var(name) = test else {
        return cond.clone();
    };
    for (at, stmt) in body.iter().enumerate().rev() {
        let Some((written, value)) = computed(stmt) else {
            break;
        };
        if written != name {
            continue;
        }
        let mut later = body[at + 1..].iter().filter_map(computed);
        let is_changed = later.any(|(other, _)| count_var_reads_expr(value, other) > 0);
        if is_changed || !is_kept(name, value, widths) {
            break;
        }
        let mut cond = cond.clone();
        replace_var_in_expr(&mut cond, name, value);
        return cond;
    }
    cond.clone()
}

/// Where a name got its value from: the first name that had it, and whether a
/// cast was on the way.
#[derive(Clone, Copy)]
struct Source<'a> {
    name: &'a str,
    is_cast: bool,
}

/// The variable `expr` has the low `bits` of, if it is one under casts that
/// keep them.
fn copied(expr: &PreHirExpr, bits: u32) -> Option<Source<'_>> {
    match expr {
        PreHirExpr::Var(name) => Some(Source {
            name,
            is_cast: false,
        }),
        PreHirExpr::Cast { ty, expr } if int_bits(ty).is_some_and(|wide| wide >= bits) => {
            let inner = copied(expr, bits)?;
            Some(Source {
                is_cast: true,
                ..inner
            })
        }
        _ => None,
    }
}

/// Where each name of the dispatching block got its value from, when all it did
/// was copy: comparisons of `x` and of a copy of `x` test one value.
struct Copies<'a> {
    bits: u32,
    widths: &'a Widths,
    source: HashMap<&'a str, Source<'a>>,
}

impl<'a> Copies<'a> {
    /// The copies that agree in the low `bits`.
    fn at_the_end_of(body: &'a [PreHirStmt], bits: u32, widths: &'a Widths) -> Copies<'a> {
        let mut copies = Copies {
            bits,
            widths,
            source: HashMap::new(),
        };
        for stmt in body {
            match computed(stmt) {
                Some((name, value)) => copies.assign(name, value),
                // It may write anything.
                None => copies.source.clear(),
            }
        }
        copies
    }

    fn assign(&mut self, name: &'a str, value: &'a PreHirExpr) {
        self.source.remove(name);
        self.source.retain(|_, from| from.name != name);
        let is_kept = self.is_declared(name, |own| own >= self.bits)
            && holds_the_bits(value, self.bits, self.widths);
        let Some(from) = copied(value, self.bits).filter(|from| is_kept && from.name != name)
        else {
            return;
        };
        let first = self.source.get(from.name).copied().unwrap_or(Source {
            is_cast: false,
            ..from
        });
        let is_cast = first.is_cast || from.is_cast;
        self.source.insert(name, Source { is_cast, ..first });
    }

    fn is_declared(&self, name: &str, is: impl Fn(u32) -> bool) -> bool {
        self.widths.get(name).is_some_and(|&bits| is(bits))
    }

    /// `base` by the first name that had its value.
    fn resolve(&self, base: PreHirExpr) -> PreHirExpr {
        let (PreHirExpr::Var(name), spelled) = (bare(&base), &base) else {
            return base;
        };
        let Some(from) = self.source.get(name.as_str()) else {
            return base;
        };
        let var = PreHirExpr::Var(from.name.to_string());
        let ty = match spelled {
            PreHirExpr::Cast { ty, .. } => ty.clone(),
            _ if from.is_cast || !self.is_declared(from.name, |own| own == self.bits) => {
                NirType::Int {
                    bits: self.bits,
                    signed: false,
                }
            }
            _ => return var,
        };
        PreHirExpr::Cast {
            ty,
            expr: Box::new(var),
        }
    }
}

// ---- the tree --------------------------------------------------------------

/// One `case` (or the `default`): where it goes and the edges it stands for.
#[derive(Clone, Debug)]
pub struct Choice<'a> {
    pub way: Way<'a>,
    pub values: Vec<i64>,
}

/// A block that dispatches, with the blocks folded into it.
#[derive(Clone, Debug)]
pub struct Dispatch<'a> {
    pub folded: Vec<usize>,
    pub selector: PreHirExpr,
    pub origin: StmtOrigin,
    pub choices: Vec<Choice<'a>>,
    /// Which choice every other value makes.
    pub default: Option<usize>,
}

/// The most work a tree may be and still become a `switch`: the sum of the
/// depths of its blocks, the first one's being 1.
///
/// The check of a `switch` takes single values down the comparisons it stands
/// for, some for each of them, so this sum is what it walks. Without a bound a
/// long chain costs it the square of its length. This much is 361 comparisons
/// in a row, or a balanced tree with 4,096 ways out. A larger tree stays as
/// comparisons.
const MOST_WORK: usize = 65_536;

/// What growing a tree asks of a block, kept for the trees of other blocks.
struct Blocks<'a> {
    from: Original<'a>,
    read_after: ReadAfter<'a>,
    is_droppable: Vec<OnceCell<bool>>,
    /// What each block tests, in terms of the names at its start.
    tests: Vec<OnceCell<Option<Test>>>,
    /// No tree prints more labels ([`Tree::label_limit`]).
    most_labels: u128,
}

impl<'a> Blocks<'a> {
    fn new(from: Original<'a>) -> Blocks<'a> {
        let n = from.cfg.n();
        let labels = |b: usize| match (from.cfg.term(b), &from.tables.cases[b]) {
            (_, Some(table)) => table.values.len(),
            (Term::Cond(..), None) => 2,
            _ => 0,
        };
        Blocks {
            from,
            read_after: ReadAfter::new(from),
            is_droppable: vec![OnceCell::new(); n],
            tests: (0..n).map(|_| OnceCell::new()).collect(),
            most_labels: (0..n).map(labels).sum::<usize>() as u128,
        }
    }

    fn is_droppable(&self, b: usize) -> bool {
        *self.is_droppable[b].get_or_init(|| self.read_after.is_droppable(b))
    }

    fn test(&self, b: usize) -> Option<&Test> {
        let test = || match &self.from.tables.terms[b] {
            Some(HostTerm::Cond(cond, _)) => {
                let cond = before(cond, &self.from.tables.bodies[b], self.from.widths)?;
                test_of(&cond, self.from.widths)
            }
            _ => None,
        };
        self.tests[b].get_or_init(test).as_ref()
    }
}

/// The exits of a tree that go one way.
struct Group<'a> {
    way: Way<'a>,
    /// How many values, each exit's counted by itself.
    len: u128,
    ranges: Vec<(u64, u64)>,
}

struct Tree<'t, 'a> {
    blocks: &'t Blocks<'a>,
    from: Original<'a>,
    copies: Copies<'a>,
    base: PreHirExpr,
    bits: u32,
    folded: Vec<usize>,
    /// In the order they were found.
    groups: Vec<Group<'a>>,
    /// Which of `groups` go to a block.
    groups_to: HashMap<usize, Vec<usize>>,
    /// How many values go by all exits, and by those of the largest group.
    sent_out: u128,
    largest: u128,
    comparisons: usize,
    listed: usize,
    /// The sum of the depths of the dispatching block and those folded.
    work: usize,
}

impl<'a> Tree<'_, 'a> {
    /// The values that leave folded block `b` by each of its edges, or `None`
    /// when it tests something else, or an edge is never taken.
    fn sent(&mut self, b: usize, reach: &Values) -> Option<Vec<(usize, Values)>> {
        let body = &self.from.tables.bodies[b];
        let sent = match (self.from.cfg.term(b), &self.from.tables.terms[b]) {
            (Term::Cond(t, f), Some(HostTerm::Cond(..))) => {
                let mut test = self.blocks.test(b)?.clone();
                test.base = self.copies.resolve(test.base);
                if !test.agrees_on((&mut self.base, self.bits)) {
                    return None;
                }
                split(reach, &test.holds, (t, f))
            }
            (Term::Switch(_), Some(HostTerm::Switch(selector, _))) => {
                self.sent_by_table(b, &before(selector, body, self.from.widths)?, reach)?
            }
            _ => return None,
        };
        sent.iter().all(|(_, set)| !set.is_empty()).then_some(sent)
    }

    /// What is added to the compared value to give a table's `selector`, if it
    /// is computed from that value.
    fn table_offset(&self, selector: &PreHirExpr) -> Option<u64> {
        // An index is widened before it is scaled; a zero extension keeps the
        // value the comparison saw.
        let mut selector = selector;
        while let PreHirExpr::Cast { ty, expr } = selector
            && int_bits(ty).is_some_and(|bits| bits > self.bits)
            && matches!(expr_type(expr), NirType::Int { bits, signed: false } if bits == self.bits)
        {
            selector = expr;
        }
        let (base, offset) = affine(selector, self.bits);
        (*bare(&self.copies.resolve(base)) == *bare(&self.base)).then_some(offset)
    }

    /// What `selector` is when the compared value is `value`, which is extended
    /// this way where it has no type that says how.
    fn index_at(&self, selector: &PreHirExpr, value: u64, extends_sign: bool) -> Option<u64> {
        let extended = |value: u64, bits: u32, signed: bool| match signed {
            true => (((value << (64 - bits)) as i64) >> (64 - bits)) as u64,
            false => value & Values::all(bits).max,
        };
        let ty = expr_type(selector);
        let typed = |value| match &ty {
            NirType::Int { bits, signed } if (1..=64).contains(bits) => {
                Some(extended(value, *bits, *signed))
            }
            _ => None,
        };
        if int_bits(&ty).is_none_or(|bits| bits == self.bits) {
            let (base, offset) = affine(selector, self.bits);
            // A variable as it stands is all of the value, or a copy of it made
            // wider.
            let is_whole = match selector {
                PreHirExpr::Var(name) => {
                    let first = self.copies.source.get(name.as_str());
                    let is_all = |name| self.copies.is_declared(name, |own| own == self.bits);
                    is_all(name) || first.is_some_and(|from| is_all(from.name))
                }
                _ => true,
            };
            let base = self.copies.resolve(base);
            if offset == 0 && is_whole && *bare(&base) == *bare(&self.base) {
                return typed(value).or(Some(extended(value, self.bits, extends_sign)));
            }
        }
        match selector {
            PreHirExpr::Cast { expr, .. } => typed(self.index_at(expr, value, extends_sign)?),
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                let PreHirExpr::Const(by, _) = **rhs else {
                    return None;
                };
                let lhs = self.index_at(lhs, value, extends_sign)?;
                match op {
                    Op::Add => typed(lhs.wrapping_add(by as u64)),
                    Op::Sub => typed(lhs.wrapping_sub(by as u64)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Whether a table asked for `selector` finds `listed` at `value`. The
    /// `offset` between them is counted round in the bits compared, and a wider
    /// `selector` goes round elsewhere.
    fn is_asked_for(&self, selector: &PreHirExpr, listed: u64, value: u64) -> bool {
        let bits = int_bits(&expr_type(selector)).unwrap_or(self.bits);
        let is_same = |index: u64| (index ^ listed) & Values::all(bits).max == 0;
        let ways = [true, false];
        bits == self.bits && int_bits(&expr_type(selector)).is_some()
            || ways
                .iter()
                .all(|&way| self.index_at(selector, value, way).is_some_and(is_same))
    }

    fn sent_by_table(
        &self,
        b: usize,
        selector: &PreHirExpr,
        reach: &Values,
    ) -> Option<Vec<(usize, Values)>> {
        let offset = self.table_offset(selector)?;
        if !holds_the_bits(selector, self.bits, self.from.widths) {
            return None;
        }
        let table = self.from.tables.cases[b].as_ref()?;
        let mut listed: BTreeMap<usize, Vec<(u64, u64)>> = BTreeMap::new();
        for &(value, target) in table.values.iter() {
            if Some(target) != table.default {
                let one = Values::round(self.bits, (value as u64).wrapping_sub(offset), 1);
                let at = one.ranges[0].0;
                if reach.contains(at) && !self.is_asked_for(selector, value as u64, at) {
                    return None;
                }
                listed.entry(target).or_default().extend(one.ranges);
            }
        }
        let all = Values::union(self.bits, listed.values().flatten().copied().collect());
        let left = reach.and(&all.complement());
        let mut sent = Vec::with_capacity(listed.len() + 1);
        for (target, ranges) in listed {
            sent.push((target, Values::union(self.bits, ranges).and(reach)));
        }
        match table.default {
            Some(default) => sent.push((default, left)),
            None if left.is_empty() => {}
            None => return None,
        }
        Some(sent)
    }

    /// Whether block `b` can go into the tree when entered from `parent`. Block
    /// 0 has one more way in than its predecessors: the function starts there.
    /// With landing pads, which are entered from calls, nothing is folded: what
    /// the folded blocks compute may be read there.
    fn may_fold(&self, parent: usize, b: usize) -> bool {
        let from = &self.from;
        from.cfg.entries().len() == 1
            && b != 0
            && *from.cfg.pred(b) == [parent]
            && !from.own.contains_key(&(parent, b))
            && from.cfg.term(b).is_decision()
            && self.blocks.is_droppable(b)
    }

    /// Follow `sent`, what leaves block `root`, down into the blocks that
    /// compare the same value: all below one edge before the next edge. `None`
    /// as soon as more labels are certain than any tree prints. A tree that is
    /// too much work is followed to its end, so that `folded` has all of it.
    fn grow(&mut self, root: usize, sent: Vec<(usize, Values)>) -> Option<()> {
        // The edges out of `b`, to what is `depth` deep.
        let edges = |b: usize, depth: usize, sent: Vec<(usize, Values)>| {
            let last_first = sent.into_iter().rev();
            last_first.map(move |(to, set)| (b, depth, to, set))
        };
        let mut open: Vec<_> = edges(root, 2, sent).collect();
        while let Some((b, depth, to, set)) = open.pop() {
            match self.may_fold(b, to).then(|| self.sent(to, &set)).flatten() {
                Some(further) => {
                    self.folded.push(to);
                    match &self.from.tables.cases[to] {
                        Some(table) => self.listed += table.values.len(),
                        None => self.comparisons += 1,
                    }
                    self.work += depth;
                    open.extend(edges(to, depth + 1, further));
                }
                None => self.leave((b, to), set),
            }
            // All groups but one are listed, and a group only grows. Two
            // targets of a table may have a value in common.
            if self.listed == 0
                && !self.is_too_much_work()
                && self.sent_out - self.largest > self.blocks.most_labels
            {
                return None;
            }
        }
        Some(())
    }

    fn is_too_much_work(&self) -> bool {
        self.work > MOST_WORK
    }

    /// The values in `set` leave the tree by `edge`.
    fn leave(&mut self, edge: (usize, usize), set: Values) {
        let way = self.from.way(edge);
        let known = self.groups_to.entry(way.block).or_default();
        let same = known.iter().find(|&&i| self.groups[i].way == way);
        let at = same.copied().unwrap_or_else(|| {
            known.push(self.groups.len());
            self.groups.push(Group {
                way,
                len: 0,
                ranges: Vec::new(),
            });
            self.groups.len() - 1
        });
        let len = set.len();
        let group = &mut self.groups[at];
        group.ranges.extend(set.ranges);
        group.len += len;
        self.sent_out += len;
        self.largest = self.largest.max(group.len);
    }

    /// The exits by where they go, in the order they were found.
    fn grouped(&mut self) -> Vec<(Way<'a>, Values)> {
        let groups = std::mem::take(&mut self.groups).into_iter();
        let set = |group: Group<'a>| (group.way, Values::union(self.bits, group.ranges));
        groups.map(set).collect()
    }

    /// The most labels worth printing: about as many as were compared with, so
    /// a range test does not become a list of its members.
    fn label_limit(&self) -> u128 {
        (2 * self.comparisons + self.listed) as u128
    }

    /// A constant as `case` prints it. A narrow selector is promoted to `int`
    /// first, and whether that extends its sign is not known here.
    fn printed(&self, value: u64) -> Option<i64> {
        let unused = 64 - self.bits;
        let signed = ((value << unused) as i64) >> unused;
        (self.bits >= 32 || signed >= 0).then_some(signed)
    }
}

/// `reach` by the two ways out of a comparison.
fn split(reach: &Values, holds: &Values, (t, f): (usize, usize)) -> Vec<(usize, Values)> {
    vec![(t, reach.and(holds)), (f, reach.and(&holds.complement()))]
}

/// Whether a dispatch is a `switch` rather than one or two tests: it has two
/// cases that go apart, or lists three values.
fn is_worth_a_switch(tree: &Tree, others: &[&(Way, Values)]) -> bool {
    let labels: u128 = others.iter().map(|(_, set)| set.len()).sum();
    let tests = tree.comparisons >= 2 || tree.listed > 0;
    tests && labels <= tree.label_limit() && (labels >= 3 || (labels == 2 && others.len() == 2))
}

/// The tree of comparisons that starts at `b`.
fn grown<'t, 'a>(blocks: &'t Blocks<'a>, b: usize) -> Option<Tree<'t, 'a>> {
    let from = blocks.from;
    let Some(HostTerm::Cond(cond, _)) = &from.tables.terms[b] else {
        return None;
    };
    let Term::Cond(t, f) = from.cfg.term(b) else {
        return None;
    };
    let body = &from.tables.bodies[b];
    let test = test_of(&unfolded(cond, body, from.widths), from.widths)?;
    let sent = split(&Values::all(test.bits), &test.holds, (t, f));
    if !only_computes(&test.base) || sent.iter().any(|(_, set)| set.is_empty()) {
        return None;
    }
    let copies = Copies::at_the_end_of(body, test.bits, from.widths);
    let mut tree = Tree {
        blocks,
        from,
        base: copies.resolve(test.base),
        copies,
        bits: test.bits,
        folded: Vec::new(),
        groups: Vec::new(),
        groups_to: HashMap::new(),
        sent_out: 0,
        largest: 0,
        comparisons: 1,
        listed: 0,
        work: 1,
    };
    tree.grow(b, sent)?;
    Some(tree)
}

/// The `switch` the comparisons in `tree`, which starts at block `b`, make.
fn compared<'a>(mut tree: Tree<'_, 'a>, b: usize) -> Option<Dispatch<'a>> {
    let Some(HostTerm::Cond(_, origin)) = &tree.from.tables.terms[b] else {
        return None;
    };
    let groups = tree.grouped();
    let default = (0..groups.len()).max_by_key(|&i| (groups[i].1.len(), std::cmp::Reverse(i)))?;
    let others: Vec<_> = (0..groups.len()).filter(|&i| i != default).collect();
    let listed: Vec<_> = others.iter().map(|&i| &groups[i]).collect();
    if !is_worth_a_switch(&tree, &listed) {
        return None;
    }
    let choices = groups.iter().enumerate().map(|(i, (way, set))| {
        let values = match i == default {
            true => Some(Vec::new()),
            false => set.iter().map(|v| tree.printed(v)).collect(),
        };
        values.map(|values| Choice { way: *way, values })
    });
    Some(Dispatch {
        choices: choices.collect::<Option<_>>()?,
        folded: tree.folded,
        selector: tree.base,
        origin: *origin,
        default: Some(default),
    })
}

/// The jump table block `b` dispatches through.
fn tabulated<'a>(from: Original<'a>, b: usize) -> Option<Dispatch<'a>> {
    let Some(HostTerm::Switch(selector, origin)) = &from.tables.terms[b] else {
        return None;
    };
    let table: &CaseTable = from.tables.cases[b].as_ref()?;
    let mut listed: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
    listed.extend(table.default.map(|target| (target, Vec::new())));
    for &(value, target) in &table.values {
        listed.entry(target).or_default().push(value);
    }
    let default = table.default;
    let default = default.and_then(|target| listed.keys().position(|&t| t == target));
    let choice = |(target, values)| Choice {
        way: from.way((b, target)),
        values,
    };
    let choices = listed.into_iter().map(choice).collect();
    Some(Dispatch {
        folded: Vec::new(),
        selector: selector.clone(),
        origin: *origin,
        choices,
        default,
    })
}

/// Every block that dispatches, by block, in the order `order` first reaches
/// them. A block folded into one dispatch starts none of its own, and neither
/// does a comparison in a tree that is too much work ([`MOST_WORK`]): part of it
/// would be a `switch`, and trying each part is work again.
pub fn find<'a>(from: Original<'a>, order: &[usize]) -> Vec<(usize, Dispatch<'a>)> {
    let mut found: Vec<(usize, Dispatch)> = Vec::new();
    let blocks = Blocks::new(from);
    let mut is_folded = vec![false; from.cfg.n()];
    let mut stays = vec![false; from.cfg.n()];
    for &b in order {
        if is_folded[b] {
            continue;
        }
        let mut tree = (!stays[b]).then(|| grown(&blocks, b)).flatten();
        if let Some(large) = tree.take_if(|tree| tree.is_too_much_work()) {
            large.folded.iter().for_each(|&b| stays[b] = true);
        }
        let dispatch = tree.and_then(|tree| compared(tree, b));
        if let Some(dispatch) = dispatch.or_else(|| tabulated(from, b)) {
            dispatch.folded.iter().for_each(|&b| is_folded[b] = true);
            found.push((b, dispatch));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn x() -> PreHirExpr {
        PreHirExpr::Var("x".into())
    }

    fn declared() -> Widths {
        Widths::from([("x".to_string(), 32)])
    }

    fn compare(op: Op, value: i64) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(x()),
            rhs: Box::new(PreHirExpr::Const(value, u32_ty())),
            ty: NirType::Bool,
        }
    }

    fn member(set: &Values, value: u32) -> bool {
        set.ranges
            .iter()
            .any(|&(low, high)| (low..=high).contains(&u64::from(value)))
    }

    #[test]
    fn a_comparison_holds_for_the_values_the_machine_takes() {
        let ops: [(Op, fn(u32, u32) -> bool); 10] = [
            (Op::Eq, |a, b| a == b),
            (Op::Ne, |a, b| a != b),
            (Op::Lt, |a, b| a < b),
            (Op::Le, |a, b| a <= b),
            (Op::Gt, |a, b| a > b),
            (Op::Ge, |a, b| a >= b),
            (Op::SLt, |a, b| (a as i32) < b as i32),
            (Op::SLe, |a, b| a as i32 <= b as i32),
            (Op::SGt, |a, b| a as i32 > b as i32),
            (Op::SGe, |a, b| a as i32 >= b as i32),
        ];
        let edges = [
            0,
            1,
            5,
            i32::MAX as u32,
            i32::MIN as u32,
            u32::MAX - 1,
            u32::MAX,
        ];
        for (op, machine) in ops {
            for constant in edges {
                let test = test_of(&compare(op, i64::from(constant as i32)), &declared()).unwrap();
                for value in edges
                    .iter()
                    .flat_map(|e| [e.wrapping_sub(1), *e, e.wrapping_add(1)])
                {
                    assert_eq!(
                        member(&test.holds, value),
                        machine(value, constant),
                        "{value} {op:?} {constant}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_range_checked_after_a_subtraction_goes_round() {
        // (x - 5) <= 3: 5..=8, and nothing below 5.
        let shifted = PreHirExpr::Binary {
            op: Op::Le,
            lhs: Box::new(PreHirExpr::Binary {
                op: Op::Sub,
                lhs: Box::new(x()),
                rhs: Box::new(PreHirExpr::Const(5, u32_ty())),
                ty: u32_ty(),
            }),
            rhs: Box::new(PreHirExpr::Const(3, u32_ty())),
            ty: NirType::Bool,
        };
        let test = test_of(&shifted, &declared()).unwrap();
        assert_eq!(test.base, x());
        assert_eq!(test.holds.ranges, [(5, 8)]);
        let outside = PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(shifted),
            ty: NirType::Bool,
        };
        let outside = test_of(&outside, &declared());
        assert_eq!(
            outside.unwrap().holds.ranges,
            [(0, 4), (9, u64::from(u32::MAX))]
        );
    }

    #[test]
    fn a_name_and_its_low_part_are_one_value_at_one_width() {
        let int = |bits, signed| NirType::Int { bits, signed };
        let cast = |ty, expr| PreHirExpr::Cast {
            ty,
            expr: Box::new(expr),
        };
        // `(int)x < (int)2`, as the host writes a signed comparison.
        let signed = PreHirExpr::Binary {
            op: Op::SLt,
            lhs: Box::new(cast(int(32, true), x())),
            rhs: Box::new(cast(int(32, true), PreHirExpr::Const(2, u32_ty()))),
            ty: NirType::Bool,
        };
        let signed = test_of(&signed, &Widths::new()).unwrap();
        assert!(!member(&signed.holds, 2) && member(&signed.holds, u32::MAX));
        let mut base = x();
        assert!(signed.agrees_on((&mut base, 32)));
        assert_eq!(base, cast(u32_ty(), x()));
        assert!(!signed.agrees_on((&mut x(), 8)));
    }

    #[test]
    fn the_low_part_of_a_widened_value_is_the_value() {
        let cast = |bits, expr| PreHirExpr::Cast {
            ty: NirType::Int {
                bits,
                signed: false,
            },
            expr: Box::new(expr),
        };
        let less_one = PreHirExpr::Binary {
            op: Op::Add,
            lhs: Box::new(cast(32, x())),
            rhs: Box::new(PreHirExpr::Const(-1, u32_ty())),
            ty: u32_ty(),
        };
        let widened = cast(32, cast(64, less_one));
        assert_eq!(affine(&widened, 32), (cast(32, x()), u64::MAX));
        // A byte of it is another value.
        assert_ne!(affine(&cast(32, cast(8, x())), 32).0, cast(32, x()));
    }

    #[test]
    fn a_copy_stands_for_what_it_copied_until_either_is_written() {
        let var = |name: &str| PreHirExpr::Var(name.into());
        let assign = |name: &str, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let widths = ["a", "b", "x"].map(|name| (name.to_string(), 32)).into();
        let copied =
            |body: &[PreHirStmt], name| Copies::at_the_end_of(body, 32, &widths).resolve(var(name));
        let mut body = vec![assign("a", var("x")), assign("b", var("a"))];
        assert_eq!(copied(&body, "b"), var("x"));
        body.push(assign("a", PreHirExpr::Const(1, u32_ty())));
        assert_eq!(copied(&body, "a"), var("a"));
        assert_eq!(copied(&body, "b"), var("x"));
        body.push(assign("x", PreHirExpr::Const(1, u32_ty())));
        assert_eq!(copied(&body, "b"), var("b"));
    }

    #[test]
    fn an_untyped_constant_is_as_wide_as_the_variable() {
        let test = PreHirExpr::Binary {
            op: Op::Eq,
            lhs: Box::new(x()),
            rhs: Box::new(PreHirExpr::Const(0, NirType::Unknown)),
            ty: NirType::Bool,
        };
        assert!(test_of(&test, &Widths::new()).is_none());
        let widths = Widths::from([("x".to_string(), 32)]);
        assert_eq!(test_of(&test, &widths).unwrap().bits, 32);
    }

    #[test]
    fn sets_of_the_widest_values_do_not_overflow() {
        let all = Values::all(64);
        assert_eq!(all.len(), 1 << 64);
        assert!(all.complement().is_empty());
        assert_eq!(moved_down(&all, 64, 7), all);
        let signed = satisfying(Op::SLt, 0, 64).unwrap();
        assert_eq!(signed.ranges, [(1 << 63, u64::MAX)]);
    }

    /// Sets of small values against a list of them.
    #[test]
    fn sets_hold_what_a_list_of_their_values_does() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut below = |n: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005);
            state = state.wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % n
        };
        for _ in 0..2_000 {
            let mut some = || {
                let count = below(6);
                let ranges = (0..count).map(|_| {
                    let low = below(32);
                    (low, (low + below(6)).min(31))
                });
                Values::union(5, ranges.collect())
            };
            let (a, b) = (some(), some());
            let has = |set: &Values, v: u64| set.iter().any(|x| x == v);
            let (both, all) = (a.and(&b), a.ranges.iter().chain(&b.ranges).copied());
            let either = Values::union(5, all.collect());
            assert_eq!(either, a.or(&b));
            for v in 0..32 {
                assert_eq!(has(&both, v), has(&a, v) && has(&b, v), "{v}: {a:?} {b:?}");
                assert_eq!(
                    has(&either, v),
                    has(&a, v) || has(&b, v),
                    "{v}: {a:?} {b:?}"
                );
            }
            assert!(both.ranges.is_sorted_by(|x, y| x.1 < y.0), "{both:?}");
        }
    }

    /// Every name in it, whichever of the kinds listed the statement is.
    #[test]
    fn what_may_be_read_elsewhere_is_what_a_block_has_not_written() {
        let var = |name: &str| PreHirExpr::Var(name.into());
        let assign = |name: &str, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let end = |name: &str| HostTerm::Ret(Some(var(name)), StmtOrigin::NONE);
        let left = PreHirStmt::Block(std::rc::Rc::new(vec![
            PreHirStmt::Expr(var("called"), StmtOrigin::NONE),
            PreHirStmt::Return(Some(var("left")), StmtOrigin::NONE),
        ]));
        let cfg = Cfg::new(vec![Term::Cond(1, 2), Term::Ret, Term::Ret]).unwrap();
        let mut tables = HostTables {
            bodies: vec![
                vec![assign("a", var("x")), assign("b", var("a"))],
                vec![assign("c", var("c"))],
                vec![],
            ],
            terms: vec![
                Some(HostTerm::Cond(var("b"), StmtOrigin::NONE)),
                Some(end("c")),
                Some(HostTerm::Leave(left)),
            ],
            cases: vec![None; 3],
            empty: vec![false, false, true],
            can_leave: vec![false; 3],
        };
        let own = EdgeReturns::from([((0, 2), end("own"))]);
        let names = |tables: &HostTables| {
            let from = Original {
                cfg: &cfg,
                tables,
                own: &own,
                computes_only: &[true; 3],
                widths: &Widths::new(),
            };
            let read = Readers::names(from)?;
            let mut read: Vec<String> = read.into_iter().map(String::from).collect();
            read.sort_unstable();
            Some(read)
        };
        let want = ["c", "called", "left", "own", "x"].map(String::from);
        assert_eq!(names(&tables), Some(want.to_vec()));
        // Its reads are not listed, so nothing is said.
        tables.bodies[1].push(PreHirStmt::Label("l".into()));
        assert_eq!(names(&tables), None);
    }

    /// Graphs of up to eight blocks, loops and self edges included, with every
    /// kind of statement that may read a name, against the forward walk.
    #[test]
    fn the_view_drops_what_the_forward_walk_says_is_not_read() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut below = |n: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005);
            state = state.wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % n
        };
        const NAMES: [&str; 4] = ["a", "b", "c", "d"];
        let var = |i: usize| PreHirExpr::Var(NAMES[i].into());
        let assign = |i: usize, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(NAMES[i].into()),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let none = StmtOrigin::NONE;
        let (mut graphs, mut kept, mut dropped) = (0, 0, 0);
        while graphs < 3_000 {
            let n = 1 + below(8);
            let terms: Vec<Term> = (0..n)
                .map(|_| match below(5) {
                    0 => Term::Ret,
                    1 => Term::Br(below(n)),
                    2 => Term::switch([below(n), below(n), below(n)]),
                    _ => Term::Cond(below(n), below(n)),
                })
                .collect();
            let Ok(cfg) = Cfg::whole(terms, vec![0]) else {
                continue;
            };
            graphs += 1;
            // Mostly assignments, so that there are blocks to drop.
            let statement = |below: &mut dyn FnMut(usize) -> usize| -> PreHirStmt {
                let (x, y) = (var(below(4)), var(below(4)));
                let inner = std::rc::Rc::new(vec![PreHirStmt::Expr(x.clone(), none)]);
                match below(16) {
                    0 => PreHirStmt::Expr(y, none),
                    1 => PreHirStmt::Assign {
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(x),
                            ty: u32_ty(),
                        },
                        rhs: y,
                        origin: none,
                    },
                    2 => PreHirStmt::If {
                        cond: y,
                        then_body: inner,
                        else_body: Default::default(),
                        origin: none,
                    },
                    3 => PreHirStmt::If {
                        cond: PreHirExpr::Const(1, NirType::Bool),
                        then_body: vec![assign(below(4), y)].into(),
                        else_body: inner,
                        origin: none,
                    },
                    4 => PreHirStmt::Block(inner),
                    5 => PreHirStmt::DoWhile {
                        body: Default::default(),
                        cond: y,
                        origin: none,
                    },
                    6 => PreHirStmt::Return(Some(y), none),
                    7 => PreHirStmt::Label("l".into()),
                    8 => assign(below(4), PreHirExpr::Const(1, u32_ty())),
                    _ => assign(below(4), y),
                }
            };
            let bodies: Vec<Vec<PreHirStmt>> = (0..n)
                .map(|_| (0..below(4)).map(|_| statement(&mut below)).collect())
                .collect();
            let terms: Vec<Option<HostTerm>> = (0..n)
                .map(|b| {
                    let x = var(below(4));
                    match cfg.term(b) {
                        Term::Br(_) => None,
                        Term::Cond(..) => Some(HostTerm::Cond(x, none)),
                        Term::Switch(_) => Some(HostTerm::Switch(x, none)),
                        Term::Ret => Some(match below(3) {
                            0 => HostTerm::Ret(None, none),
                            1 => HostTerm::Ret(Some(x), none),
                            _ => HostTerm::Leave(PreHirStmt::Block(
                                vec![PreHirStmt::Expr(x, none), PreHirStmt::Return(None, none)]
                                    .into(),
                            )),
                        }),
                    }
                })
                .collect();
            let mut own = EdgeReturns::new();
            for b in 0..n {
                for to in cfg.term(b).targets() {
                    if below(5) == 0 {
                        let value = (below(2) == 0).then(|| var(below(4)));
                        own.insert((b, to), HostTerm::Ret(value, none));
                    }
                }
            }
            let computes_only: Vec<bool> = (0..n).map(|_| below(8) != 0).collect();
            let tables = HostTables {
                empty: bodies.iter().map(Vec::is_empty).collect(),
                can_leave: vec![false; n],
                bodies,
                terms,
                cases: vec![None; n],
            };
            let from = Original {
                cfg: &cfg,
                tables: &tables,
                own: &own,
                computes_only: &computes_only,
                widths: &Widths::new(),
            };
            let (view, checker) = (ReadAfter::new(from), Readers::new(from));
            for b in 0..n {
                for name in NAMES {
                    let walked = from.is_read_after(b, vec![name]);
                    assert_eq!(
                        view.is_read_after(b, name),
                        walked,
                        "{name} after {b}: {cfg:?} {:?} {:?} {own:?}",
                        tables.bodies,
                        tables.terms
                    );
                }
                let is_droppable = view.is_droppable(b);
                assert_eq!(is_droppable, checker.is_droppable(b), "block {b}: {cfg:?}");
                if !tables.bodies[b].is_empty() {
                    match is_droppable {
                        true => dropped += 1,
                        false => kept += 1,
                    }
                }
            }
        }
        // Both answers are common, so that each has been compared.
        assert!(dropped > 500 && kept > 500, "{dropped} {kept}");
    }

    /// A loop of comparisons of `x`, each of which computes a value of its own
    /// that nothing reads and a flag that the first block reads, and an `if` of
    /// copies, as a loop's back edge has one. Walking forward from each block
    /// goes round the loop once for each.
    #[test]
    fn a_loop_is_not_walked_once_for_each_block_asked_about() {
        let count = 300;
        let next = |b: usize| Term::Cond(count, (b + 1) % count);
        let cfg = Cfg::whole((0..count).map(next).chain([Term::Ret]).collect(), vec![0]);
        let cfg = cfg.expect("admitted");
        let assign = |name: &str, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let one = || PreHirExpr::Const(1, u32_ty());
        let mut bodies: Vec<Vec<PreHirStmt>> = (0..count)
            .map(|b| vec![assign(&format!("t{b}"), one()), assign("flag", one())])
            .collect();
        let copy = PreHirStmt::If {
            cond: x(),
            then_body: vec![assign("copy", x())].into(),
            else_body: Default::default(),
            origin: StmtOrigin::NONE,
        };
        bodies[0] = vec![assign("seen", PreHirExpr::Var("flag".into())), copy];
        bodies.push(Vec::new());
        let asks = |b: usize| HostTerm::Cond(compare(Op::Eq, b as i64), StmtOrigin::NONE);
        let end = HostTerm::Ret(None, StmtOrigin::NONE);
        let tables = HostTables {
            empty: bodies.iter().map(Vec::is_empty).collect(),
            can_leave: vec![false; count + 1],
            bodies,
            terms: (0..count).map(asks).chain([end]).map(Some).collect(),
            cases: vec![None; count + 1],
        };
        let from = Original {
            cfg: &cfg,
            tables: &tables,
            own: &EdgeReturns::new(),
            computes_only: &vec![true; count + 1],
            widths: &declared(),
        };
        WALKED.set(0);
        let order: Vec<usize> = (0..=count).collect();
        let found = find(from, &order);
        // Every block was asked about. All but the first and the one before it,
        // whose flag the first reads, are in one `switch`.
        assert_eq!(found[0].1.folded.len(), count - 2);
        assert!(WALKED.get() <= 4 * count, "{} blocks walked", WALKED.get());
    }

    /// A loop in which each block computes a value that the next one reads, so
    /// that each answer is next door, and that the head reads as well. Following
    /// each name all the way back from the head goes round the loop for each.
    #[test]
    fn a_value_read_next_door_is_not_followed_round_the_loop() {
        let count = 300;
        let next = |b: usize| Term::Cond(count, (b + 1) % count);
        let cfg = Cfg::whole((0..count).map(next).chain([Term::Ret]).collect(), vec![0]);
        let cfg = cfg.expect("admitted");
        let assign = |name: String, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let value = |b: usize| format!("t{b}");
        let read = |b: usize| assign("seen".into(), PreHirExpr::Var(value(b)));
        let mut bodies: Vec<Vec<PreHirStmt>> = (0..count)
            .map(|b| {
                let one = PreHirExpr::Const(1, u32_ty());
                vec![read((b + count - 1) % count), assign(value(b), one)]
            })
            .collect();
        bodies[0].splice(0..0, (0..count).map(read));
        bodies.push(Vec::new());
        let tables = HostTables {
            empty: bodies.iter().map(Vec::is_empty).collect(),
            can_leave: vec![false; count + 1],
            bodies,
            terms: vec![None; count + 1],
            cases: vec![None; count + 1],
        };
        let from = Original {
            cfg: &cfg,
            tables: &tables,
            own: &EdgeReturns::new(),
            computes_only: &vec![true; count + 1],
            widths: &declared(),
        };
        WALKED.set(0);
        let view = ReadAfter::new(from);
        assert!((0..count).all(|b| !view.is_droppable(b)));
        assert!(WALKED.get() <= count, "{} blocks walked", WALKED.get());
    }

    /// Many blocks write one name, each going on to the next or leaving for a
    /// long run of blocks that do not write it, at the end of which it is read.
    /// Walking back anew for each writer goes up the run once for each.
    #[test]
    fn the_walk_for_a_name_is_kept_between_questions() {
        let (writers, run) = (300, 300);
        let writer = |b: usize| match b + 1 < writers {
            true => Term::Cond(b + 1, writers),
            false => Term::Br(writers),
        };
        let long = (writers..writers + run).map(|b| Term::Br(b + 1));
        let terms = (0..writers).map(writer).chain(long).chain([Term::Ret]);
        let cfg = Cfg::whole(terms.collect(), vec![0]).expect("admitted");
        let assign = |name: &str, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let one = PreHirExpr::Const(1, u32_ty());
        let mut bodies = vec![vec![assign("v", one)]; writers];
        bodies.resize(writers + run, Vec::new());
        bodies.push(vec![assign("seen", PreHirExpr::Var("v".into()))]);
        let n = bodies.len();
        let tables = HostTables {
            empty: bodies.iter().map(Vec::is_empty).collect(),
            can_leave: vec![false; n],
            bodies,
            terms: vec![None; n],
            cases: vec![None; n],
        };
        let from = Original {
            cfg: &cfg,
            tables: &tables,
            own: &EdgeReturns::new(),
            computes_only: &vec![true; n],
            widths: &declared(),
        };
        WALKED.set(0);
        let view = ReadAfter::new(from);
        assert!((0..writers).all(|b| !view.is_droppable(b)));
        assert!(
            WALKED.get() <= writers + run,
            "{} blocks walked",
            WALKED.get()
        );
    }

    /// A walk that recursed per block would not fit the thread.
    #[test]
    fn a_name_is_followed_down_a_long_function() {
        let walk = || {
            let count = 100_000;
            let next = (1..=count).map(Term::Br);
            let cfg = Cfg::new(next.chain([Term::Ret]).collect()).unwrap();
            let last = PreHirExpr::Var("last".into());
            let mut terms = vec![None; count];
            terms.push(Some(HostTerm::Ret(Some(last), StmtOrigin::NONE)));
            let n = cfg.n();
            let tables = HostTables {
                bodies: vec![Vec::new(); n],
                terms,
                cases: vec![None; n],
                empty: vec![true; n],
                can_leave: vec![false; n],
            };
            let from = Original {
                cfg: &cfg,
                tables: &tables,
                own: &EdgeReturns::new(),
                computes_only: &vec![true; n],
                widths: &Widths::new(),
            };
            assert!(from.is_read_after(0, vec!["last"]));
            assert!(!from.is_read_after(0, vec!["nowhere"]));
        };
        let thread = std::thread::Builder::new().stack_size(2 << 20).spawn(walk);
        thread.expect("a thread").join().expect("no panic");
    }
}
