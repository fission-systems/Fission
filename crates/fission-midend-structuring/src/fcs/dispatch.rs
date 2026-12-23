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
//! ([`Original::is_read_after`]). [`check_view`](super::check::check_view)
//! follows single values through the original blocks and compares where they
//! leave.

use std::collections::HashMap;

use fission_midend_core::ir::{NirType, StmtOrigin};
use fission_midend_prehir::util::expr_type;
use fission_midend_prehir::{
    PreHirBinaryOp as Op, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};

use super::cfg::{Cfg, Term, bits};
use super::emit::CaseTable;
use super::view::{EdgeReturns, HostTables, HostTerm};
use crate::guarded_tail_pure::{count_var_reads_expr, replace_var_in_expr, stmt_reads_var};
use crate::switch::only_computes;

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

/// The bits of the names compared with a constant that has no type.
pub type Widths = HashMap<String, u32>;

/// Every name in `expr` compared with a constant that has no type.
pub(super) fn compared_untyped<'e>(expr: &'e PreHirExpr, out: &mut Vec<&'e str>) {
    match expr {
        PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } => {
            compared_untyped(expr, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => match (&**lhs, &**rhs) {
            (PreHirExpr::Var(name), PreHirExpr::Const(_, NirType::Unknown))
            | (PreHirExpr::Const(_, NirType::Unknown), PreHirExpr::Var(name)) => out.push(name),
            _ => [lhs, rhs].iter().for_each(|e| compared_untyped(e, out)),
        },
        _ => {}
    }
}

fn term_reads(term: Option<&HostTerm>, name: &str) -> bool {
    match term {
        Some(HostTerm::Cond(expr, _) | HostTerm::Switch(expr, _)) => {
            count_var_reads_expr(expr, name) > 0
        }
        Some(HostTerm::Ret(value, _)) => value
            .as_ref()
            .is_some_and(|value| count_var_reads_expr(value, name) > 0),
        Some(HostTerm::Leave(stmt)) => stmt_reads_var(stmt, name),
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
    pub(super) fn is_read_after(&self, b: usize, names: Vec<&'a str>) -> bool {
        let mut asked: Vec<Vec<&str>> = vec![Vec::new(); self.cfg.n()];
        let mut pending = vec![(b, names)];
        while let Some((from, names)) = pending.pop() {
            for to in self.cfg.term(from).targets() {
                // A `return` of its own belongs to the edge, not to the block.
                let is_own = self.own.contains_key(&(from, to));
                let new = |name: &&&str| is_own || !asked[to].contains(name);
                let fresh: Vec<&str> = names.iter().filter(new).copied().collect();
                if !is_own {
                    asked[to].extend(&fresh);
                }
                match self.unread_along((from, to), fresh) {
                    Some(left) if left.is_empty() => {}
                    Some(left) => pending.push((to, left)),
                    None => return true,
                }
            }
        }
        false
    }

    /// The names of `names` still to follow after the edge `(from, to)` and what
    /// it leads to; `None` when one is read there.
    fn unread_along(
        &self,
        (from, to): (usize, usize),
        names: Vec<&'a str>,
    ) -> Option<Vec<&'a str>> {
        match self.own.get(&(from, to)) {
            Some(leaf) => {
                let is_read = names.iter().any(|name| term_reads(Some(leaf), name));
                (!is_read).then(Vec::new)
            }
            None => self.unwritten_after(to, names),
        }
    }

    /// Whether leaving out the statements of block `b` changes nothing.
    pub(super) fn is_droppable(&self, b: usize) -> bool {
        let body = &self.tables.bodies[b];
        let names: Option<Vec<&str>> = body.iter().map(|s| Some(computed(s)?.0)).collect();
        match names {
            Some(names) if names.is_empty() => true,
            Some(names) => self.computes_only[b] && !self.is_read_after(b, names),
            None => false,
        }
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
        let pairs = (self.ranges.iter()).flat_map(|a| other.ranges.iter().map(move |b| (a, b)));
        let common = pairs.map(|(a, b)| (a.0.max(b.0), a.1.min(b.1)));
        Values {
            max: self.max,
            ranges: common.filter(|(low, high)| low <= high).collect(),
        }
    }

    fn or(&self, other: &Values) -> Values {
        self.complement().and(&other.complement()).complement()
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

/// `expr` as `base + offset`, `bits` wide.
fn affine(expr: &PreHirExpr, bits: u32) -> (PreHirExpr, u64) {
    let expr = normal(expr, bits);
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = &expr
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
#[derive(Debug)]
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
    if int_bits(&expr_type(tested)).is_some_and(|b| b != bits) {
        return None;
    }
    let (base, offset) = affine(tested, bits);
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

/// `expr`, read at the end of `body`, in terms of the names at its start.
fn before(expr: &PreHirExpr, body: &[PreHirStmt]) -> Option<PreHirExpr> {
    let mut expr = expr.clone();
    for stmt in body.iter().rev() {
        let (name, value) = computed(stmt)?;
        replace_var_in_expr(&mut expr, name, value);
    }
    Some(expr)
}

/// A condition that is a variable of its own, as the comparison `body` gave it,
/// if that still means the same at the end.
fn unfolded(cond: &PreHirExpr, body: &[PreHirStmt]) -> PreHirExpr {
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
        if later.any(|(other, _)| count_var_reads_expr(value, other) > 0) {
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
    source: HashMap<&'a str, Source<'a>>,
}

impl<'a> Copies<'a> {
    /// The copies that agree in the low `bits`.
    fn at_the_end_of(body: &'a [PreHirStmt], bits: u32) -> Copies<'a> {
        let mut copies = Copies {
            bits,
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
        let Some(from) = copied(value, self.bits).filter(|from| from.name != name) else {
            return;
        };
        let first = self.source.get(from.name).copied().unwrap_or(Source {
            is_cast: false,
            ..from
        });
        let is_cast = first.is_cast || from.is_cast;
        self.source.insert(name, Source { is_cast, ..first });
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
            _ if from.is_cast => NirType::Int {
                bits: self.bits,
                signed: false,
            },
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

struct Tree<'a> {
    from: Original<'a>,
    copies: Copies<'a>,
    base: PreHirExpr,
    bits: u32,
    folded: Vec<usize>,
    exits: Vec<((usize, usize), Values)>,
    comparisons: usize,
    listed: usize,
}

impl<'a> Tree<'a> {
    /// The values that leave folded block `b` by each of its edges, or `None`
    /// when it tests something else, or an edge is never taken.
    fn sent(&mut self, b: usize, reach: &Values) -> Option<Vec<(usize, Values)>> {
        let body = &self.from.tables.bodies[b];
        let sent = match (self.from.cfg.term(b), &self.from.tables.terms[b]) {
            (Term::Cond(t, f), Some(HostTerm::Cond(cond, _))) => {
                let mut test = test_of(&before(cond, body)?, self.from.widths)?;
                test.base = self.copies.resolve(test.base);
                if !test.agrees_on((&mut self.base, self.bits)) {
                    return None;
                }
                split(reach, &test.holds, (t, f))
            }
            (Term::Switch(_), Some(HostTerm::Switch(selector, _))) => {
                self.sent_by_table(b, &before(selector, body)?, reach)?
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

    fn sent_by_table(
        &self,
        b: usize,
        selector: &PreHirExpr,
        reach: &Values,
    ) -> Option<Vec<(usize, Values)>> {
        let offset = self.table_offset(selector)?;
        let table = self.from.tables.cases[b].as_ref()?;
        let mut left = reach.clone();
        let mut sent = Vec::new();
        for target in bits(table.targets()).filter(|&t| Some(t) != table.default) {
            let listed = table.values.iter().filter(|(_, to)| *to == target);
            let set = listed.fold(Values::none(self.bits), |set, (value, _)| {
                let one = (*value as u64).wrapping_sub(offset);
                set.or(&Values::round(self.bits, one, 1))
            });
            left = left.and(&set.complement());
            sent.push((target, set.and(reach)));
        }
        match table.default {
            Some(default) => sent.push((default, left)),
            None if left.is_empty() => {}
            None => return None,
        }
        Some(sent)
    }

    /// Whether block `b` can go into the tree when entered from `parent`.
    fn may_fold(&self, parent: usize, b: usize) -> bool {
        let from = &self.from;
        from.cfg.pred(b) == 1 << parent
            && !from.own.contains_key(&(parent, b))
            && from.cfg.term(b).is_decision()
            && from.is_droppable(b)
    }

    /// Follow `sent`, what leaves block `b`, down into the blocks that compare
    /// the same value.
    fn grow(&mut self, b: usize, sent: Vec<(usize, Values)>) {
        for (to, set) in sent {
            match self.may_fold(b, to).then(|| self.sent(to, &set)).flatten() {
                Some(further) => {
                    self.folded.push(to);
                    match &self.from.tables.cases[to] {
                        Some(table) => self.listed += table.values.len(),
                        None => self.comparisons += 1,
                    }
                    self.grow(to, further);
                }
                None => self.exits.push(((b, to), set)),
            }
        }
    }

    /// The exits by where they go, in the order they were found.
    fn grouped(&self) -> Vec<(Way<'a>, Values)> {
        let mut groups: Vec<(Way, Values)> = Vec::new();
        for (edge, set) in &self.exits {
            let way = self.from.way(*edge);
            match groups.iter_mut().find(|(w, _)| *w == way) {
                Some((_, all)) => *all = all.or(set),
                None => groups.push((way, set.clone())),
            }
        }
        groups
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
fn grown<'a>(from: Original<'a>, b: usize, cond: &PreHirExpr) -> Option<Tree<'a>> {
    let Term::Cond(t, f) = from.cfg.term(b) else {
        return None;
    };
    let body = &from.tables.bodies[b];
    let test = test_of(&unfolded(cond, body), from.widths)?;
    let sent = split(&Values::all(test.bits), &test.holds, (t, f));
    if !only_computes(&test.base) || sent.iter().any(|(_, set)| set.is_empty()) {
        return None;
    }
    let copies = Copies::at_the_end_of(body, test.bits);
    let mut tree = Tree {
        from,
        base: copies.resolve(test.base),
        copies,
        bits: test.bits,
        folded: Vec::new(),
        exits: Vec::new(),
        comparisons: 1,
        listed: 0,
    };
    tree.grow(b, sent);
    Some(tree)
}

/// The `switch` the comparisons from block `b` on make.
fn compared<'a>(from: Original<'a>, b: usize) -> Option<Dispatch<'a>> {
    let Some(HostTerm::Cond(cond, origin)) = &from.tables.terms[b] else {
        return None;
    };
    let tree = grown(from, b, cond)?;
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
    let mut choices: Vec<Choice> = Vec::new();
    let mut default = None;
    for target in bits(table.targets()) {
        let way = from.way((b, target));
        let at = choices.iter().position(|c| c.way == way);
        let at = at.unwrap_or_else(|| {
            choices.push(Choice {
                way,
                values: Vec::new(),
            });
            choices.len() - 1
        });
        let listed = table.values.iter().filter(|(_, to)| *to == target);
        choices[at].values.extend(listed.map(|(value, _)| value));
        if table.default == Some(target) {
            default = Some(at);
        }
    }
    Some(Dispatch {
        folded: Vec::new(),
        selector: selector.clone(),
        origin: *origin,
        choices,
        default,
    })
}

/// Every block that dispatches, by block, in the order `order` first reaches
/// them. A block folded into one dispatch starts none of its own.
pub fn find<'a>(from: Original<'a>, order: &[usize]) -> Vec<(usize, Dispatch<'a>)> {
    let mut found: Vec<(usize, Dispatch)> = Vec::new();
    for &b in order {
        if found.iter().any(|(_, d)| d.folded.contains(&b)) {
            continue;
        }
        let dispatch = compared(from, b).or_else(|| tabulated(from, b));
        found.extend(dispatch.map(|d| (b, d)));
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
                let test =
                    test_of(&compare(op, i64::from(constant as i32)), &Widths::new()).unwrap();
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
        let test = test_of(&shifted, &Widths::new()).unwrap();
        assert_eq!(test.base, x());
        assert_eq!(test.holds.ranges, [(5, 8)]);
        let outside = PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(shifted),
            ty: NirType::Bool,
        };
        let outside = test_of(&outside, &Widths::new());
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
        let copied = |body: &[PreHirStmt], name| Copies::at_the_end_of(body, 32).resolve(var(name));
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
        let mut names = Vec::new();
        compared_untyped(&test, &mut names);
        assert_eq!(names, ["x"]);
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
}
