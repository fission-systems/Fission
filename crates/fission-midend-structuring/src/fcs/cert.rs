//! Certificates (derivation trees) and costs (RFC §3, §6).

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::rc::Rc;

/// A CFG edge named by `(source block, slot)`: slot 0 is the `Br` edge or the
/// true edge of a `Cond`, slot 1 the false edge; a `Switch` has one slot per
/// distinct target, in ascending order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Edge {
    pub src: usize,
    pub slot: u32,
}

impl Edge {
    fn write_canon(self, s: &mut String) {
        let _ = match self.slot {
            0 | 1 => write!(s, ">{}", self.src * 2 + self.slot as usize),
            slot => write!(s, ">{}.{slot}", self.src),
        };
    }

    /// The order of what [`Edge::write_canon`] writes, each followed by `next`.
    fn cmp_canon(self, other: Edge, next: u8) -> Ordering {
        let number = |e: Edge| match e.slot {
            0 | 1 => (e.src * 2 + e.slot as usize, next),
            _ => (e.src, b'.'),
        };
        let slots = || match (self.slot, other.slot) {
            (2.., 2..) => cmp_numbers((self.slot as usize, next), (other.slot as usize, next)),
            _ => Ordering::Equal,
        };
        cmp_numbers(number(self), number(other)).then_with(slots)
    }
}

/// The byte after a certificate that nothing follows: less than any other, as
/// a string is less than a longer one it begins.
const END: u8 = 0;

/// The order of two decimal numbers as text, each with the byte after it.
fn cmp_numbers((x, after_x): (usize, u8), (y, after_y): (usize, u8)) -> Ordering {
    if x == y {
        return after_x.cmp(&after_y);
    }
    let digits = |mut n: usize, after: u8| {
        // `usize::MAX` has 20 digits.
        let mut text = [0u8; 21];
        let mut at = text.len() - 1;
        text[at] = after;
        loop {
            at -= 1;
            text[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                return (text, at);
            }
        }
    };
    let ((x, from_x), (y, from_y)) = (digits(x, after_x), digits(y, after_y));
    x[from_x..].cmp(&y[from_y..])
}

/// The order of two lists: of the first items that differ, else the shorter one
/// first.
fn cmp_lists<X>(x: &[X], y: &[X], cmp: impl Fn(&X, &X) -> Ordering) -> Ordering {
    let mut each = x.iter().zip(y).map(|(p, q)| cmp(p, q));
    let differs = each.find(|o| o.is_ne());
    differs.unwrap_or_else(|| x.len().cmp(&y.len()))
}

/// How an edge leaves a region (RFC §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Fallthrough(Edge),
    Goto(Edge),
    /// These two belong to the innermost loop.
    Break(Edge),
    Continue(Edge),
}

impl Exit {
    /// The first byte of the exit in a canonical string.
    fn canon_tag(self) -> u8 {
        match self {
            Exit::Fallthrough(_) => b'~',
            Exit::Goto(_) => b'>',
            Exit::Break(_) => b'b',
            Exit::Continue(_) => b'c',
        }
    }

    /// The jump, if there is one.
    fn write_jump(self, s: &mut String) {
        match self {
            Exit::Fallthrough(_) => {}
            Exit::Goto(e) => e.write_canon(s),
            Exit::Break(e) | Exit::Continue(e) => {
                s.push(self.canon_tag().into());
                e.write_canon(s);
            }
        }
    }

    /// The order of what a `Transfer` arm writes, each followed by `next`.
    fn cmp_canon(self, other: Exit, next: u8) -> Ordering {
        match (self, other) {
            (Exit::Goto(x), Exit::Goto(y))
            | (Exit::Break(x), Exit::Break(y))
            | (Exit::Continue(x), Exit::Continue(y)) => x.cmp_canon(y, next),
            _ => self.canon_tag().cmp(&other.canon_tag()),
        }
    }
}

/// Where control goes when a loop is left by `break`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// To whatever is next in the text.
    Flow,
    /// To this block, by a `goto` behind the loop.
    Goto(usize),
    /// By a `break` or `continue` behind the loop, of the loop around.
    Break,
    Continue,
}

impl After {
    /// The first byte in a canonical string.
    fn canon_tag(self) -> u8 {
        match self {
            After::Flow => b'~',
            After::Goto(_) => b'>',
            After::Break => b'b',
            After::Continue => b'c',
        }
    }

    fn write_canon(self, s: &mut String) {
        s.push(self.canon_tag().into());
        if let After::Goto(to) = self {
            let _ = write!(s, "{to}");
        }
    }

    /// The order of what [`After::write_canon`] writes, each followed by `next`.
    fn cmp_canon(self, other: After, next: u8) -> Ordering {
        match (self, other) {
            (After::Goto(x), After::Goto(y)) => cmp_numbers((x, next), (y, next)),
            _ => self.canon_tag().cmp(&other.canon_tag()),
        }
    }
}

/// Where a loop asks whether to go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopForm {
    /// `while (1) { .. }`
    Forever,
    /// `while (c) { .. }`
    While,
    /// `do { .. } while (c);`
    DoWhile,
}

impl LoopForm {
    fn canon_tag(self) -> u8 {
        match self {
            LoopForm::Forever => b'f',
            LoopForm::While => b'w',
            LoopForm::DoWhile => b'd',
        }
    }
}

/// One arm of a `Conditional` or a `Switch`. The edge a nested arm realizes is
/// the arm's position (true arm: slot 0, false arm: slot 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arm {
    Nested(Rc<Region>),
    Transfer(Exit),
}

impl Arm {
    fn own(&self) -> u64 {
        match self {
            Arm::Nested(r) => r.own(),
            Arm::Transfer(_) => 0,
        }
    }

    /// The edge an explicit `goto` arm takes.
    pub fn goto_edge(&self) -> Option<Edge> {
        match self {
            Arm::Transfer(Exit::Goto(e)) => Some(*e),
            _ => None,
        }
    }

    /// The first byte of the arm in a canonical string.
    fn canon_tag(&self) -> u8 {
        match self {
            Arm::Nested(_) => b'{',
            Arm::Transfer(exit) => exit.canon_tag(),
        }
    }

    fn cmp_canon(&self, other: &Arm, next: u8) -> Ordering {
        match (self, other) {
            (Arm::Nested(x), Arm::Nested(y)) => x.cmp_canon_before(y, b'}'),
            (Arm::Transfer(x), Arm::Transfer(y)) => x.cmp_canon(*y, next),
            _ => self.canon_tag().cmp(&other.canon_tag()),
        }
    }

    pub fn nested(&self) -> Option<&Region> {
        match self {
            Arm::Nested(r) => Some(r),
            Arm::Transfer(_) => None,
        }
    }
}

/// The stratified grammar of RFC §3. Labels are a property, not an expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Region {
    Basic {
        block: usize,
        exit: Exit,
    },
    Return(usize),
    Conditional {
        block: usize,
        t: Arm,
        f: Arm,
    },
    /// One arm per distinct target, in slot order.
    Switch {
        block: usize,
        arms: Vec<Arm>,
    },
    /// One after another, at least two. The chart joins two at a time and never
    /// flattens: its tie-break is the canonical string.
    Sequence(Vec<Rc<Region>>),
    /// `body` again and again. It starts at the block every round starts at,
    /// and its end leads there. No rule of the chart forms one.
    Loop {
        form: LoopForm,
        body: Rc<Region>,
        after: After,
    },
}

impl Region {
    /// First block control reaches when entering the region.
    pub fn entry(&self) -> usize {
        match self {
            Region::Basic { block, .. } => *block,
            Region::Return(b) => *b,
            Region::Conditional { block, .. } | Region::Switch { block, .. } => *block,
            Region::Sequence(items) => items[0].entry(),
            Region::Loop { body, .. } => body.entry(),
        }
    }

    /// Canonical string; the deterministic final tie-break (RFC §5.4).
    pub fn canon(&self) -> String {
        let mut s = String::new();
        self.write_canon(&mut s);
        s
    }

    /// The order of the two canonical strings, without writing them.
    pub fn cmp_canon(&self, other: &Region) -> Ordering {
        self.cmp_canon_before(other, END)
    }

    /// The first byte of the canonical string.
    fn canon_tag(&self) -> u8 {
        match self {
            Region::Basic { exit, .. } => match exit {
                Exit::Fallthrough(_) => b'B',
                _ => b'G',
            },
            Region::Return(_) => b'R',
            Region::Conditional { .. } => b'C',
            Region::Switch { .. } => b'W',
            Region::Sequence(..) => b'S',
            Region::Loop { .. } => b'L',
        }
    }

    /// [`Region::cmp_canon`] where `next` is the byte after both strings.
    ///
    /// Both are read from one place on, so as long as nothing differed the same
    /// bytes were read and the same byte comes next. It decides when the
    /// block number of one begins the other's (`1` and `12`).
    fn cmp_canon_before(&self, other: &Region, next: u8) -> Ordering {
        if std::ptr::eq(self, other) {
            return Ordering::Equal;
        }
        let blocks = |x: &usize, y: &usize, next| cmp_numbers((*x, next), (*y, next));
        match (self, other) {
            (
                Region::Basic {
                    block: x,
                    exit: Exit::Fallthrough(_),
                },
                Region::Basic {
                    block: y,
                    exit: Exit::Fallthrough(_),
                },
            )
            | (Region::Return(x), Region::Return(y)) => blocks(x, y, next),
            (
                Region::Basic {
                    block: x,
                    exit: by_x,
                },
                Region::Basic {
                    block: y,
                    exit: by_y,
                },
            ) if self.canon_tag() == other.canon_tag() => {
                cmp_numbers((*x, by_x.canon_tag()), (*y, by_y.canon_tag()))
                    .then_with(|| by_x.cmp_canon(*by_y, next))
            }
            (
                Region::Conditional {
                    block: x,
                    t: tx,
                    f: fx,
                },
                Region::Conditional {
                    block: y,
                    t: ty,
                    f: fy,
                },
            ) => blocks(x, y, b'(')
                .then_with(|| tx.cmp_canon(ty, b','))
                .then_with(|| fx.cmp_canon(fy, b')')),
            (Region::Switch { block: x, arms: ax }, Region::Switch { block: y, arms: ay }) => {
                // `)` is less than the first byte of any arm.
                let arms = || cmp_lists(ax, ay, |p, q| p.cmp_canon(q, b','));
                blocks(x, y, b'(').then_with(arms)
            }
            // The byte after an item is `,`, and after the last one `)`. That is
            // less than `,`, and both are less than any byte an item goes on
            // with, so `,` serves for every item.
            (Region::Sequence(x), Region::Sequence(y)) => {
                cmp_lists(x, y, |p, q| p.cmp_canon_before(q, b','))
            }
            (
                Region::Loop {
                    form: fx,
                    body: bx,
                    after: ax,
                },
                Region::Loop {
                    form: fy,
                    body: by,
                    after: ay,
                },
            ) => (fx.canon_tag().cmp(&fy.canon_tag()))
                .then_with(|| bx.cmp_canon_before(by, b','))
                .then_with(|| ax.cmp_canon(*ay, b')')),
            _ => self.canon_tag().cmp(&other.canon_tag()),
        }
    }

    fn write_canon(&self, s: &mut String) {
        match self {
            Region::Basic { block, exit } => {
                let _ = match exit {
                    Exit::Fallthrough(_) => write!(s, "B{block}"),
                    _ => write!(s, "G{block}"),
                };
                exit.write_jump(s);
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
            Region::Switch { block, arms } => {
                let _ = write!(s, "W{block}(");
                for arm in arms {
                    Self::write_arm(arm, s);
                    s.push(',');
                }
                s.push(')');
            }
            Region::Sequence(items) => {
                s.push('S');
                for (i, item) in items.iter().enumerate() {
                    s.push(if i == 0 { '(' } else { ',' });
                    item.write_canon(s);
                }
                s.push(')');
            }
            Region::Loop { form, body, after } => {
                s.push('L');
                s.push(form.canon_tag().into());
                s.push('(');
                body.write_canon(s);
                s.push(',');
                after.write_canon(s);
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
            Arm::Transfer(exit) => exit.write_jump(s),
        }
    }

    /// Every block the region owns, as a set.
    pub fn own(&self) -> u64 {
        match self {
            Region::Basic { block, .. } => 1 << block,
            Region::Return(b) => 1 << b,
            Region::Conditional { block, t, f } => (1 << block) | t.own() | f.own(),
            Region::Switch { block, arms } => {
                arms.iter().fold(1 << block, |own, arm| own | arm.own())
            }
            Region::Sequence(items) => items.iter().fold(0, |own, item| own | item.own()),
            Region::Loop { body, .. } => body.own(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_is_written_as_before_and_a_list_flat() {
        let r = |b| Rc::new(Region::Return(b));
        assert_eq!(Region::Sequence(vec![r(1), r(12)]).canon(), "S(R1,R12)");
        assert_eq!(
            Region::Sequence(vec![r(1), r(2), r(3)]).canon(),
            "S(R1,R2,R3)"
        );
    }
}
