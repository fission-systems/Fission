//! Known-bits domain: for each bit of an n-bit value, "is 0", "is 1" or
//! "unknown".
//!
//! The concretization of an element is every value that agrees with all the
//! known bits. Bottom (no value) is the element in which some bit is claimed
//! to be both 0 and 1; [`KnownBits::bottom`] is its canonical form.
//!
//! Every operation is an over-approximation: if `x` is in `a` and `y` is in
//! `b`, then `x op y` is in `a.op(b)`. That is checked exhaustively for small
//! widths in the tests of [`super::value_facts`], where this domain is used.

/// Per-bit knowledge about an n-bit value, `1 <= bits <= 64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownBits {
    zeros: u64,
    ones: u64,
    bits: u32,
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

impl KnownBits {
    /// No bit known.
    pub fn top(bits: u32) -> Self {
        Self {
            zeros: 0,
            ones: 0,
            bits,
        }
    }

    /// No value at all.
    pub fn bottom(bits: u32) -> Self {
        Self {
            zeros: mask(bits),
            ones: mask(bits),
            bits,
        }
    }

    /// Every bit known.
    pub fn constant(value: u64, bits: u32) -> Self {
        let m = mask(bits);
        Self {
            zeros: !value & m,
            ones: value & m,
            bits,
        }
    }

    /// From explicit masks; bits outside the width are ignored.
    pub fn from_masks(zeros: u64, ones: u64, bits: u32) -> Self {
        let m = mask(bits);
        Self {
            zeros: zeros & m,
            ones: ones & m,
            bits,
        }
        .canonical()
    }

    fn canonical(self) -> Self {
        if self.zeros & self.ones != 0 {
            Self::bottom(self.bits)
        } else {
            self
        }
    }

    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Bits known to be 0.
    pub fn zeros(&self) -> u64 {
        self.zeros
    }

    /// Bits known to be 1.
    pub fn ones(&self) -> u64 {
        self.ones
    }

    pub fn is_bottom(&self) -> bool {
        self.zeros & self.ones != 0
    }

    pub fn is_top(&self) -> bool {
        self.zeros == 0 && self.ones == 0
    }

    pub fn contains(&self, value: u64) -> bool {
        let value = value & mask(self.bits);
        !self.is_bottom() && value & self.zeros == 0 && !value & self.ones == 0
    }

    /// The value, when every bit is known.
    pub fn as_constant(&self) -> Option<u64> {
        (!self.is_bottom() && (self.zeros | self.ones) == mask(self.bits)).then_some(self.ones)
    }

    /// Smallest value consistent with the known bits (unsigned).
    pub fn umin(&self) -> u64 {
        self.ones
    }

    /// Largest value consistent with the known bits (unsigned).
    pub fn umax(&self) -> u64 {
        !self.zeros & mask(self.bits)
    }

    /// Smallest value `>= at` consistent with the known bits, if any.
    pub fn ceil(&self, at: u64) -> Option<u64> {
        if self.is_bottom() {
            return None;
        }
        let m = mask(self.bits);
        let at = at & m;
        let fixed = self.zeros | self.ones;
        let mismatch = (at ^ self.ones) & fixed;
        if mismatch == 0 {
            return Some(at);
        }
        // Above the highest fixed bit that disagrees, `at` already fits.
        let i = 63 - mismatch.leading_zeros();
        let below = |bit: u32| (1u64 << bit) - 1;
        if self.ones & (1 << i) != 0 {
            // Needs a 1 where `at` has 0: raise it, then take the least tail.
            Some((at & !below(i) & !(1 << i)) | (1 << i) | (self.ones & below(i)))
        } else {
            // Needs a 0 where `at` has 1: carry into the lowest free bit above
            // that is still 0, then take the least tail.
            let room = !at & !fixed & m & !below(i) & !(1 << i);
            if room == 0 {
                return None;
            }
            let j = room.trailing_zeros();
            Some((at & !below(j)) | (1 << j) | (self.ones & below(j)))
        }
    }

    /// Largest value `<= at` consistent with the known bits, if any.
    pub fn floor(&self, at: u64) -> Option<u64> {
        // Complementing every value reverses the order and swaps the roles of
        // the known zeros and ones.
        let m = mask(self.bits);
        self.not().ceil(!at & m).map(|v| !v & m)
    }

    /// Number of bits not known.
    pub fn unknown_count(&self) -> u32 {
        (!(self.zeros | self.ones) & mask(self.bits)).count_ones()
    }

    /// Least upper bound: a bit stays known only if both sides agree on it.
    pub fn join(&self, other: &Self) -> Self {
        if self.is_bottom() {
            return *other;
        }
        if other.is_bottom() {
            return *self;
        }
        Self {
            zeros: self.zeros & other.zeros,
            ones: self.ones & other.ones,
            bits: self.bits,
        }
    }

    /// Greatest lower bound: everything either side knows.
    pub fn meet(&self, other: &Self) -> Self {
        Self {
            zeros: self.zeros | other.zeros,
            ones: self.ones | other.ones,
            bits: self.bits,
        }
        .canonical()
    }

    fn lift2(&self, other: &Self, f: impl FnOnce(&Self, &Self) -> Self) -> Self {
        if self.is_bottom() || other.is_bottom() {
            Self::bottom(self.bits)
        } else {
            f(self, other)
        }
    }

    pub fn not(&self) -> Self {
        if self.is_bottom() {
            return *self;
        }
        Self {
            zeros: self.ones,
            ones: self.zeros,
            bits: self.bits,
        }
    }

    pub fn and(&self, other: &Self) -> Self {
        self.lift2(other, |a, b| Self {
            zeros: a.zeros | b.zeros,
            ones: a.ones & b.ones,
            bits: a.bits,
        })
    }

    pub fn or(&self, other: &Self) -> Self {
        self.lift2(other, |a, b| Self {
            zeros: a.zeros & b.zeros,
            ones: a.ones | b.ones,
            bits: a.bits,
        })
    }

    pub fn xor(&self, other: &Self) -> Self {
        self.lift2(other, |a, b| Self {
            zeros: (a.zeros & b.zeros) | (a.ones & b.ones),
            ones: (a.zeros & b.ones) | (a.ones & b.zeros),
            bits: a.bits,
        })
    }

    /// `a + b + carry_in`, where the carry-in is known to be `carry_zero`
    /// ("may not be 1") and/or `carry_one` ("must be 1").
    ///
    /// The sum of the two maxima and the sum of the two minima bound every
    /// carry chain; a result bit is known where both operand bits and the
    /// carry into that position are known.
    fn add_carry(&self, other: &Self, carry_zero: bool, carry_one: bool) -> Self {
        let m = mask(self.bits);
        let possible_sum_zero = self
            .umax()
            .wrapping_add(other.umax())
            .wrapping_add(u64::from(!carry_zero));
        let possible_sum_one = self
            .umin()
            .wrapping_add(other.umin())
            .wrapping_add(u64::from(carry_one));
        let carry_known_zero = !(possible_sum_zero ^ self.zeros ^ other.zeros);
        let carry_known_one = possible_sum_one ^ self.ones ^ other.ones;
        let known = (carry_known_zero | carry_known_one)
            & (self.zeros | self.ones)
            & (other.zeros | other.ones);
        Self {
            zeros: !possible_sum_zero & known & m,
            ones: possible_sum_one & known & m,
            bits: self.bits,
        }
    }

    pub fn add(&self, other: &Self) -> Self {
        self.lift2(other, |a, b| a.add_carry(b, true, false))
    }

    /// `a - b`, as `a + !b + 1`.
    pub fn sub(&self, other: &Self) -> Self {
        self.lift2(other, |a, b| a.add_carry(&b.not(), false, true))
    }

    /// Low bits of a product: `a` with `i` trailing zeros times `b` with `j`
    /// trailing zeros has at least `i + j`.
    pub fn mul(&self, other: &Self) -> Self {
        self.lift2(other, |a, b| {
            if let (Some(x), Some(y)) = (a.as_constant(), b.as_constant()) {
                return Self::constant(x.wrapping_mul(y), a.bits);
            }
            let trailing = |k: &Self| (!k.zeros).trailing_zeros().min(k.bits);
            let zeros = (trailing(a) + trailing(b)).min(a.bits);
            Self {
                zeros: mask(zeros),
                ones: 0,
                bits: a.bits,
            }
        })
    }

    /// Shift left by a known count; counts at or beyond the width give zero.
    pub fn shl_const(&self, count: u64) -> Self {
        if self.is_bottom() {
            return *self;
        }
        if count >= u64::from(self.bits) {
            return Self::constant(0, self.bits);
        }
        let m = mask(self.bits);
        Self {
            zeros: ((self.zeros << count) | mask(count as u32)) & m,
            ones: (self.ones << count) & m,
            bits: self.bits,
        }
    }

    /// Logical shift right by a known count; counts at or beyond the width give zero.
    pub fn lshr_const(&self, count: u64) -> Self {
        if self.is_bottom() {
            return *self;
        }
        if count >= u64::from(self.bits) {
            return Self::constant(0, self.bits);
        }
        let m = mask(self.bits);
        let vacated = m & !(m >> count);
        Self {
            zeros: (self.zeros >> count) | vacated,
            ones: self.ones >> count,
            bits: self.bits,
        }
    }

    /// Arithmetic shift right by a known count; counts at or beyond the width
    /// fill with the sign bit.
    pub fn ashr_const(&self, count: u64) -> Self {
        if self.is_bottom() {
            return *self;
        }
        let count = count.min(u64::from(self.bits - 1));
        let m = mask(self.bits);
        let sign = 1u64 << (self.bits - 1);
        let vacated = m & !(m >> count);
        Self {
            zeros: (self.zeros >> count) | if self.zeros & sign != 0 { vacated } else { 0 },
            ones: (self.ones >> count) | if self.ones & sign != 0 { vacated } else { 0 },
            bits: self.bits,
        }
    }

    /// Zero-extend to a wider width.
    pub fn zext(&self, new_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        Self {
            zeros: self.zeros | (mask(new_bits) & !mask(self.bits)),
            ones: self.ones,
            bits: new_bits,
        }
    }

    /// Sign-extend to a wider width.
    pub fn sext(&self, new_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        let high = mask(new_bits) & !mask(self.bits);
        let sign = 1u64 << (self.bits - 1);
        Self {
            zeros: self.zeros | if self.zeros & sign != 0 { high } else { 0 },
            ones: self.ones | if self.ones & sign != 0 { high } else { 0 },
            bits: new_bits,
        }
    }

    /// Keep the low `new_bits` bits.
    pub fn trunc(&self, new_bits: u32) -> Self {
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        let m = mask(new_bits);
        Self {
            zeros: self.zeros & m,
            ones: self.ones & m,
            bits: new_bits,
        }
    }
}
