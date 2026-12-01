//! Reduced product of the wrapping-interval domain ([`CircleRange`]) and the
//! known-bits domain ([`KnownBits`]) over n-bit values (research prototype,
//! #1226).
//!
//! A [`ValueFacts`] stands for the values that are in *both* components.
//! *Reduction* lets each component sharpen the other: known bits bound the
//! interval (`ones <= x <= !zeros`), and a non-wrapping interval fixes the
//! high bits its two ends share. A constant is not a third component: it is
//! the element whose interval is a singleton and whose bits are all known,
//! and reduction makes either imply the other.
//!
//! # Soundness
//!
//! Every operation over-approximates: for `x` in `a` and `y` in `b`,
//! `x op y` is in `a.op(b)`; `join` contains both arguments; `widen` contains
//! both arguments; `reduce` removes no value that is in both components. The
//! tests check this exhaustively over every element at small widths and
//! record how often the product is strictly more precise than either
//! component alone.
//!
//! # Use of `CircleRange`
//!
//! `CircleRange` is reused as the interval owner, but only through the
//! operations an exhaustive 4-bit check found sound: `join`, `widen`, `add`,
//! `sub`, `and_const`, `cast_unsigned`, and `shr_const` **on non-wrapping
//! arcs only**. `CircleRange::meet` is not used at all, and `shr_const` is not
//! used on arcs that wrap past zero: the same check found both lose members
//! there (the ignored tests named `existing_*` fail until that is fixed).
//! Reduction therefore intersects with plain unsigned bounds instead of
//! calling `meet`.
//!
//! Branch conditions are not used to refine anything here; that needs
//! executable-edge evidence and belongs to a caller that has it.

use super::circle_range::CircleRange;
use super::known_bits::KnownBits;

#[cfg(test)]
mod tests;

fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Which components are tracked. The single-domain modes exist so the
/// product can be compared against each domain on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domains {
    /// Interval and known bits, reduced against each other.
    Product,
    /// Interval only; known bits stay unknown.
    IntervalOnly,
    /// Known bits only; the interval stays unknown.
    KnownBitsOnly,
}

/// What is known about one n-bit value, `1 <= bits <= 64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueFacts {
    range: CircleRange,
    known: KnownBits,
}

impl ValueFacts {
    /// Nothing known.
    pub fn top(bits: u32) -> Self {
        Self {
            range: CircleRange::top(bits),
            known: KnownBits::top(bits),
        }
    }

    /// No value: the definition is never reached with a value.
    pub fn bottom(bits: u32) -> Self {
        Self {
            range: CircleRange::bottom(bits),
            known: KnownBits::bottom(bits),
        }
    }

    /// Exactly `value`.
    pub fn constant(value: u64, bits: u32) -> Self {
        Self {
            range: CircleRange::singleton(value, bits),
            known: KnownBits::constant(value, bits),
        }
    }

    /// The two components as given, reduced against each other.
    pub fn from_parts(range: CircleRange, known: KnownBits) -> Self {
        Self { range, known }.reduce()
    }

    /// `0` or `1` in an n-bit value: what a p-code comparison produces.
    pub fn boolean(bits: u32) -> Self {
        Self::from_parts(CircleRange::interval(0, 2, bits), KnownBits::top(bits))
    }

    pub fn bits(&self) -> u32 {
        self.known.bits()
    }

    pub fn range(&self) -> &CircleRange {
        &self.range
    }

    pub fn known(&self) -> &KnownBits {
        &self.known
    }

    pub fn is_bottom(&self) -> bool {
        self.range.is_bottom() || self.known.is_bottom()
    }

    pub fn is_top(&self) -> bool {
        self.range.is_top() && self.known.is_top()
    }

    /// Is `value` among the values this element stands for?
    pub fn contains(&self, value: u64) -> bool {
        let value = value & mask(self.bits());
        if self.is_bottom() || !self.known.contains(value) {
            return false;
        }
        match self.unsigned_bounds() {
            Bounds::Top => true,
            Bounds::Plain(lo, last) => lo <= value && value <= last,
            Bounds::Wrapped(lo, last) => value >= lo || value <= last,
        }
    }

    /// The single value, if exactly one remains.
    pub fn as_constant(&self) -> Option<u64> {
        if self.is_bottom() {
            return None;
        }
        self.known
            .as_constant()
            .or_else(|| self.range.singleton_value())
    }

    /// An upper bound on how many values remain, for precision comparisons:
    /// the smaller of the interval's size and `2^(unknown bits)`.
    pub fn count_bound(&self) -> u128 {
        if self.is_bottom() {
            return 0;
        }
        self.range.count().min(1u128 << self.known.unknown_count())
    }

    fn unsigned_bounds(&self) -> Bounds {
        if self.range.is_top() {
            return Bounds::Top;
        }
        let lo = self.range.lo();
        let last = self.range.hi().wrapping_sub(1) & mask(self.bits());
        if lo <= last {
            Bounds::Plain(lo, last)
        } else {
            Bounds::Wrapped(lo, last)
        }
    }

    fn plain_bounds(&self) -> Option<(u64, u64)> {
        match self.unsigned_bounds() {
            Bounds::Plain(lo, last) => Some((lo, last)),
            _ => None,
        }
    }

    fn range_from(lo: u64, last: u64, bits: u32) -> CircleRange {
        // `interval` is half-open; `[lo, last + 1)` over the whole width has
        // equal ends and is, correctly, top.
        CircleRange::interval(lo, last.wrapping_add(1), bits)
    }

    /// Let each component sharpen the other. Removes no value that is in both.
    pub fn reduce(self) -> Self {
        let bits = self.bits();
        if self.is_bottom() {
            return Self::bottom(bits);
        }
        let mut range = self.range;
        let mut known = self.known;
        // Each direction can enable the other once more; three rounds reach a
        // fixed point for the bounds used here and the loop stops early.
        for _ in 0..3 {
            let before = (range, known);

            // bits -> interval: move each end inwards to the nearest value
            // the known bits allow. `umin` and `umax` are the extreme such
            // values, so this also clips to `[umin, umax]`.
            let (umin, umax) = (known.umin(), known.umax());
            let current = Self { range, known }.unsigned_bounds();
            match current {
                Bounds::Top => range = Self::range_from(umin, umax, bits),
                Bounds::Plain(lo, last) => match (known.ceil(lo), known.floor(last)) {
                    (Some(lo), Some(last)) if lo <= last => {
                        range = Self::range_from(lo, last, bits);
                    }
                    _ => return Self::bottom(bits),
                },
                Bounds::Wrapped(lo, last) => {
                    // The arc is [lo, max] and [0, last]; tighten each half.
                    match (known.ceil(lo), known.floor(last)) {
                        (None, None) => return Self::bottom(bits),
                        (Some(lo), None) => range = Self::range_from(lo, umax, bits),
                        (None, Some(last)) => range = Self::range_from(umin, last, bits),
                        // Both halves survive: still one arc through zero.
                        (Some(lo), Some(last)) => range = Self::range_from(lo, last, bits),
                    }
                }
            }

            // interval -> bits: the two ends of a non-wrapping interval share
            // their high bits, and so does everything between them.
            if let Bounds::Plain(lo, last) = (Self { range, known }).unsigned_bounds() {
                let differing = lo ^ last;
                let shared = if differing == 0 {
                    mask(bits)
                } else {
                    mask(bits) & !mask(64 - differing.leading_zeros())
                };
                known = known.meet(&KnownBits::from_masks(!lo & shared, lo & shared, bits));
                if known.is_bottom() {
                    return Self::bottom(bits);
                }
            }

            if (range, known) == before {
                break;
            }
        }
        Self { range, known }
    }

    /// Drop the components `domains` does not track.
    pub fn restrict(self, domains: Domains) -> Self {
        let bits = self.bits();
        if self.is_bottom() {
            return Self::bottom(bits);
        }
        match domains {
            Domains::Product => self,
            Domains::IntervalOnly => Self {
                range: self.range,
                known: KnownBits::top(bits),
            },
            Domains::KnownBitsOnly => Self {
                range: CircleRange::top(bits),
                known: self.known,
            },
        }
    }

    /// Least upper bound used at phis.
    pub fn join(&self, other: &Self) -> Self {
        if self.is_bottom() {
            return *other;
        }
        if other.is_bottom() {
            return *self;
        }
        Self {
            range: self.range.join(&other.range),
            known: self.known.join(&other.known),
        }
    }

    /// Widening against the previous approximation `prev`: contains both.
    /// The interval jumps to top unless it is already inside `prev`; known
    /// bits only ever lose knowledge and need no widening.
    pub fn widen(&self, prev: &Self) -> Self {
        if prev.is_bottom() {
            return *self;
        }
        if self.is_bottom() {
            return *prev;
        }
        Self {
            range: self.range.widen(&prev.range),
            known: self.known.join(&prev.known),
        }
    }

    fn lift2(&self, other: &Self, bits: u32, f: impl FnOnce(&Self, &Self) -> Self) -> Self {
        if self.is_bottom() || other.is_bottom() {
            Self::bottom(bits)
        } else {
            f(self, other)
        }
    }

    pub fn add(&self, other: &Self) -> Self {
        self.lift2(other, self.bits(), |a, b| Self {
            range: a.range.add(&b.range),
            known: a.known.add(&b.known),
        })
    }

    pub fn sub(&self, other: &Self) -> Self {
        self.lift2(other, self.bits(), |a, b| Self {
            range: a.range.sub(&b.range),
            known: a.known.sub(&b.known),
        })
    }

    pub fn mul(&self, other: &Self) -> Self {
        self.lift2(other, self.bits(), |a, b| {
            if let (Some(x), Some(y)) = (a.as_constant(), b.as_constant()) {
                return Self::constant(x.wrapping_mul(y), a.bits());
            }
            Self {
                range: CircleRange::top(a.bits()),
                known: a.known.mul(&b.known),
            }
        })
    }

    pub fn and(&self, other: &Self) -> Self {
        self.lift2(other, self.bits(), |a, b| {
            let bits = a.bits();
            let range = match (a.as_constant(), b.as_constant()) {
                (_, Some(m)) => a.range.and_const(m),
                (Some(m), _) => b.range.and_const(m),
                _ => CircleRange::top(bits),
            };
            Self {
                range,
                known: a.known.and(&b.known),
            }
        })
    }

    pub fn or(&self, other: &Self) -> Self {
        self.lift2(other, self.bits(), |a, b| Self {
            range: CircleRange::top(a.bits()),
            known: a.known.or(&b.known),
        })
    }

    pub fn xor(&self, other: &Self) -> Self {
        self.lift2(other, self.bits(), |a, b| Self {
            range: CircleRange::top(a.bits()),
            known: a.known.xor(&b.known),
        })
    }

    pub fn not(&self) -> Self {
        let bits = self.bits();
        if self.is_bottom() {
            return Self::bottom(bits);
        }
        // `!x == mask - x` reverses a non-wrapping interval.
        let range = match self.plain_bounds() {
            Some((lo, last)) => Self::range_from(!last & mask(bits), !lo & mask(bits), bits),
            None => CircleRange::top(bits),
        };
        Self {
            range,
            known: self.known.not(),
        }
    }

    /// Two's-complement negation, as `0 - x`.
    pub fn neg(&self) -> Self {
        Self::constant(0, self.bits()).sub(self)
    }

    /// Shift left by `count`; an unknown count gives no information.
    pub fn shl(&self, count: &Self) -> Self {
        self.lift2(count, self.bits(), |a, c| {
            let bits = a.bits();
            let Some(k) = c.as_constant() else {
                return Self::top(bits);
            };
            if k >= u64::from(bits) {
                return Self::constant(0, bits);
            }
            let range = match a.plain_bounds() {
                // No bit is shifted out, so the order of the ends is kept.
                Some((lo, last)) if last <= mask(bits) >> k => {
                    Self::range_from(lo << k, last << k, bits)
                }
                _ => CircleRange::top(bits),
            };
            Self {
                range,
                known: a.known.shl_const(k),
            }
        })
    }

    /// Logical shift right by `count`; an unknown count gives no information.
    pub fn lshr(&self, count: &Self) -> Self {
        self.lift2(count, self.bits(), |a, c| {
            let bits = a.bits();
            let Some(k) = c.as_constant() else {
                return Self::top(bits);
            };
            if k >= u64::from(bits) {
                return Self::constant(0, bits);
            }
            // `CircleRange::shr_const` is only sound on non-wrapping arcs.
            let range = match a.plain_bounds() {
                Some(_) => a.range.shr_const(k as u32),
                None => CircleRange::top(bits),
            };
            Self {
                range,
                known: a.known.lshr_const(k),
            }
        })
    }

    /// Arithmetic shift right by `count`; an unknown count gives no information.
    pub fn ashr(&self, count: &Self) -> Self {
        self.lift2(count, self.bits(), |a, c| {
            let bits = a.bits();
            let Some(k) = c.as_constant() else {
                return Self::top(bits);
            };
            Self {
                range: CircleRange::top(bits),
                known: a.known.ashr_const(k),
            }
        })
    }

    /// Zero-extend to a wider width.
    pub fn zext(&self, new_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        // A wrapping arc does not survive the cast; the known-zero high bits
        // then bound it by the old width on reduction.
        Self {
            range: self.range.cast_unsigned(new_bits),
            known: self.known.zext(new_bits),
        }
    }

    /// Sign-extend to a wider width.
    pub fn sext(&self, new_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        let old_bits = self.bits();
        let sign = 1u64 << (old_bits - 1);
        // An interval that stays on one side of the sign boundary keeps its
        // order: untouched below it, offset by the new high bits above it.
        let range = match self.plain_bounds() {
            Some((lo, last)) if last < sign => Self::range_from(lo, last, new_bits),
            Some((lo, last)) if lo >= sign => {
                let high = mask(new_bits) & !mask(old_bits);
                Self::range_from(lo | high, last | high, new_bits)
            }
            _ => CircleRange::top(new_bits),
        };
        Self {
            range,
            known: self.known.sext(new_bits),
        }
    }

    /// Keep the low `new_bits` bits.
    pub fn trunc(&self, new_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        Self {
            range: self.range.cast_unsigned(new_bits),
            known: self.known.trunc(new_bits),
        }
    }

    /// `self == other` as a boolean of `out_bits` bits.
    pub fn eq(&self, other: &Self, out_bits: u32) -> Self {
        self.lift2(other, out_bits, |a, b| {
            if let (Some(x), Some(y)) = (a.as_constant(), b.as_constant()) {
                return Self::constant(u64::from(x == y), out_bits);
            }
            // A bit one side knows to be 0 and the other to be 1, or two
            // non-wrapping intervals that do not touch: never equal.
            let bit_conflict =
                (a.known.zeros() & b.known.ones()) | (a.known.ones() & b.known.zeros()) != 0;
            let apart = match (a.plain_bounds(), b.plain_bounds()) {
                (Some((al, ah)), Some((bl, bh))) => ah < bl || bh < al,
                _ => false,
            };
            if bit_conflict || apart {
                Self::constant(0, out_bits)
            } else {
                Self::boolean(out_bits)
            }
        })
    }

    /// `self != other` as a boolean of `out_bits` bits.
    pub fn ne(&self, other: &Self, out_bits: u32) -> Self {
        match self.eq(other, out_bits).as_constant() {
            Some(v) => Self::constant(v ^ 1, out_bits),
            None if self.is_bottom() || other.is_bottom() => Self::bottom(out_bits),
            None => Self::boolean(out_bits),
        }
    }

    /// Unsigned `self < other` as a boolean of `out_bits` bits.
    pub fn ult(&self, other: &Self, out_bits: u32) -> Self {
        self.lift2(other, out_bits, |a, b| {
            // Reduction keeps every interval inside [umin, umax], so top and
            // wrapping arcs still have usable unsigned bounds from the bits.
            let bounds = |v: &Self| v.plain_bounds().unwrap_or((v.known.umin(), v.known.umax()));
            let ((al, ah), (bl, bh)) = (bounds(a), bounds(b));
            if ah < bl {
                Self::constant(1, out_bits)
            } else if al >= bh {
                Self::constant(0, out_bits)
            } else {
                Self::boolean(out_bits)
            }
        })
    }

    /// Unsigned `self <= other` as a boolean of `out_bits` bits.
    pub fn ule(&self, other: &Self, out_bits: u32) -> Self {
        match other.ult(self, out_bits).as_constant() {
            Some(v) => Self::constant(v ^ 1, out_bits),
            None if self.is_bottom() || other.is_bottom() => Self::bottom(out_bits),
            None => Self::boolean(out_bits),
        }
    }

    /// Number of set bits, as a value of `out_bits` bits.
    pub fn popcount(&self, out_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(out_bits);
        }
        let least = u64::from(self.known.ones().count_ones());
        let most = u64::from(self.known.umax().count_ones());
        if most > mask(out_bits) {
            return Self::top(out_bits);
        }
        Self {
            range: Self::range_from(least, most, out_bits),
            known: KnownBits::top(out_bits),
        }
    }
}

enum Bounds {
    Top,
    /// `lo <= last`: the values `lo..=last`.
    Plain(u64, u64),
    /// `lo > last`: the values `lo..=max` and `0..=last`.
    Wrapped(u64, u64),
}
