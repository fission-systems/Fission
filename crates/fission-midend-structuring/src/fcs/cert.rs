//! Certificates (derivation trees) and costs (RFC §3, §6).

use std::fmt::Write as _;
use std::rc::Rc;

/// A CFG edge named by `(source block, slot)`: slot 0 is the `Br` edge or the
/// true edge of a `Cond`, slot 1 the false edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Edge {
    pub src: usize,
    pub slot: u8,
}

impl Edge {
    /// Position in an edge set (`u128`).
    pub fn index(self) -> usize {
        self.src * 2 + self.slot as usize
    }

    pub fn from_index(i: usize) -> Edge {
        Edge {
            src: i / 2,
            slot: (i % 2) as u8,
        }
    }

    pub fn bit(self) -> u128 {
        1u128 << self.index()
    }
}

/// How an edge leaves a region (RFC §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Fallthrough(Edge),
    Goto(Edge),
}

/// One arm of a `Conditional`. The edge a nested arm realizes is the arm's
/// position (true arm: slot 0, false arm: slot 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arm {
    Nested(Rc<Region>),
    Transfer(Exit),
}

/// The stratified grammar of RFC §3. Labels are a property, not an expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Region {
    Basic { block: usize, exit: Exit },
    Return(usize),
    Conditional { block: usize, t: Arm, f: Arm },
    Sequence(Rc<Region>, Rc<Region>),
}

impl Region {
    /// First block control reaches when entering the region.
    pub fn entry(&self) -> usize {
        match self {
            Region::Basic { block, .. } => *block,
            Region::Return(b) => *b,
            Region::Conditional { block, .. } => *block,
            Region::Sequence(a, _) => a.entry(),
        }
    }

    /// Canonical string; the deterministic final tie-break (RFC §5.4).
    pub fn canon(&self) -> String {
        let mut s = String::new();
        self.write_canon(&mut s);
        s
    }

    fn write_canon(&self, s: &mut String) {
        match self {
            Region::Basic { block, exit } => {
                let _ = match exit {
                    Exit::Fallthrough(_) => write!(s, "B{block}"),
                    Exit::Goto(e) => write!(s, "G{block}>{}", e.src * 2 + e.slot as usize),
                };
            }
            Region::Return(b) => {
                let _ = write!(s, "R{b}");
            }
            Region::Conditional { block, t, f } => {
                let _ = write!(s, "C{block}(");
                Self::write_arm(t, s);
                s.push(',');
                Self::write_arm(f, s);
                s.push(')');
            }
            Region::Sequence(a, b) => {
                s.push_str("S(");
                a.write_canon(s);
                s.push(',');
                b.write_canon(s);
                s.push(')');
            }
        }
    }

    fn write_arm(arm: &Arm, s: &mut String) {
        match arm {
            Arm::Nested(r) => {
                s.push('{');
                r.write_canon(s);
                s.push('}');
            }
            Arm::Transfer(Exit::Fallthrough(_)) => s.push('~'),
            Arm::Transfer(Exit::Goto(e)) => {
                let _ = write!(s, ">{}", e.src * 2 + e.slot as usize);
            }
        }
    }

    /// Every block the region owns, as a set.
    pub fn own(&self) -> u64 {
        match self {
            Region::Basic { block, .. } => 1 << block,
            Region::Return(b) => 1 << b,
            Region::Conditional { block, t, f } => {
                let arm = |a: &Arm| match a {
                    Arm::Nested(r) => r.own(),
                    Arm::Transfer(_) => 0,
                };
                (1 << block) | arm(t) | arm(f)
            }
            Region::Sequence(a, b) => a.own() | b.own(),
        }
    }
}

/// `C = (G, D, A)` lexicographic, plus the resource `h` (RFC §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Cost {
    /// Explicit gotos.
    pub g: u32,
    /// Cumulative block nesting depth.
    pub d: u32,
    /// Canonical AST node count (no label nodes).
    pub a: u32,
    /// Structural nesting height.
    pub h: u32,
}

impl Cost {
    /// The lexicographic objective `(G, D, A)`.
    pub fn lex(&self) -> (u32, u32, u32) {
        (self.g, self.d, self.a)
    }

    /// Componentwise `<=` over all four components (S1/S2 dominance).
    pub fn le(&self, o: &Cost) -> bool {
        self.g <= o.g && self.d <= o.d && self.a <= o.a && self.h <= o.h
    }

    /// Strict Pareto dominance over `[G, D, A, h]`.
    pub fn dominates(&self, o: &Cost) -> bool {
        self.le(o) && self != o
    }

    pub fn add(&self, o: &Cost) -> Cost {
        Cost {
            g: self.g + o.g,
            d: self.d + o.d,
            a: self.a + o.a,
            h: self.h.max(o.h),
        }
    }
}

/// The non-dominated subset of `costs`, sorted, without duplicates.
pub fn pareto(costs: impl IntoIterator<Item = Cost>) -> Vec<Cost> {
    let mut all: Vec<Cost> = costs.into_iter().collect();
    all.sort_by_key(|c| (c.g, c.d, c.a, c.h));
    all.dedup();
    let snapshot = all.clone();
    all.retain(|c| !snapshot.iter().any(|o| o.dominates(c)));
    all
}
