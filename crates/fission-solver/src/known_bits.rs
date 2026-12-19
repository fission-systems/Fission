//! Context-independent known-bits abstract interpretation on the persistent
//! expression DAG.
//!
//! A [`KnownBits`] value records, for one bitvector width (1 through 512), the
//! bits that are provably zero or one in every assignment of the expression.
//! Bits in neither mask are unknown. Values are conservative and
//! context-independent: they never depend on assertions, assumptions or any
//! other solver scope. Contextual facts belong in a separate scope-aware
//! analysis instead of this cache.

use crate::ast::{Sort, SymExpr};
use crate::expr_dag::ExprDag;
use crate::validate::{DagNodeId, DagOp};

/// Largest bitvector width represented by [`BitMask`] and [`KnownBits`].
pub const MAX_KNOWN_BITS_WIDTH: u32 = 512;
const LIMBS: usize = 8;

/// Fixed-capacity bit mask covering 1 through 512 bits, little-endian limbs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BitMask([u64; LIMBS]);

impl BitMask {
    pub const ZERO: Self = Self([0; LIMBS]);

    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        let mut limbs = [0; LIMBS];
        limbs[0] = value;
        Self(limbs)
    }

    #[must_use]
    pub fn bit(&self, index: u32) -> bool {
        if index >= MAX_KNOWN_BITS_WIDTH {
            return false;
        }
        (self.0[(index / 64) as usize] >> (index % 64)) & 1 != 0
    }

    pub fn set(&mut self, index: u32, value: bool) {
        if index >= MAX_KNOWN_BITS_WIDTH {
            return;
        }
        let limb = &mut self.0[(index / 64) as usize];
        let bit = 1u64 << (index % 64);
        if value {
            *limb |= bit;
        } else {
            *limb &= !bit;
        }
    }

    #[must_use]
    pub const fn low_u64(&self) -> u64 {
        self.0[0]
    }

    #[must_use]
    pub fn any(&self) -> bool {
        self.0.iter().any(|&limb| limb != 0)
    }

    #[must_use]
    pub fn count_ones(&self) -> u32 {
        self.0.iter().map(|limb| limb.count_ones()).sum()
    }

    fn mask(width: u32) -> Self {
        let mut limbs = [0u64; LIMBS];
        if width >= MAX_KNOWN_BITS_WIDTH {
            limbs = [u64::MAX; LIMBS];
            return Self(limbs);
        }
        let full = (width / 64) as usize;
        let remainder = width % 64;
        for limb in limbs.iter_mut().take(full) {
            *limb = u64::MAX;
        }
        if remainder != 0 {
            limbs[full] = (1u64 << remainder) - 1;
        }
        Self(limbs)
    }

    fn truncated(self, width: u32) -> Self {
        if width >= MAX_KNOWN_BITS_WIDTH {
            return self;
        }
        let mut limbs = self.0;
        let full = (width / 64) as usize;
        let remainder = width % 64;
        if remainder == 0 {
            for limb in limbs.iter_mut().skip(full) {
                *limb = 0;
            }
        } else {
            limbs[full] &= (1u64 << remainder) - 1;
            for limb in limbs.iter_mut().skip(full + 1) {
                *limb = 0;
            }
        }
        Self(limbs)
    }

    fn and(self, rhs: Self) -> Self {
        let mut out = [0u64; LIMBS];
        for (dst, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            *dst = a & b;
        }
        Self(out)
    }

    fn or(self, rhs: Self) -> Self {
        let mut out = [0u64; LIMBS];
        for (dst, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            *dst = a | b;
        }
        Self(out)
    }

    fn xor(self, rhs: Self) -> Self {
        let mut out = [0u64; LIMBS];
        for (dst, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            *dst = a ^ b;
        }
        Self(out)
    }

    fn shl(self, amount: u32, width: u32) -> Self {
        if amount >= MAX_KNOWN_BITS_WIDTH {
            return Self::ZERO;
        }
        let limb_shift = (amount / 64) as usize;
        let bit_shift = amount % 64;
        let mut out = [0u64; LIMBS];
        for (dst, slot) in out.iter_mut().enumerate().skip(limb_shift) {
            let src = dst - limb_shift;
            let mut value = self.0[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                value |= self.0[src - 1] >> (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out).truncated(width)
    }

    fn shr(self, amount: u32) -> Self {
        if amount >= MAX_KNOWN_BITS_WIDTH {
            return Self::ZERO;
        }
        let limb_shift = (amount / 64) as usize;
        let bit_shift = amount % 64;
        let mut out = [0u64; LIMBS];
        for (dst, slot) in out.iter_mut().enumerate() {
            let src = dst + limb_shift;
            if src >= LIMBS {
                break;
            }
            let mut value = self.0[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < LIMBS {
                value |= self.0[src + 1] << (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn any_at_or_above(self, index: u32) -> bool {
        if index >= MAX_KNOWN_BITS_WIDTH {
            return false;
        }
        let limb = (index / 64) as usize;
        let offset = index % 64;
        if offset != 0 && (self.0[limb] >> offset) != 0 {
            return true;
        }
        if offset == 0 && self.0[limb] != 0 {
            return true;
        }
        self.0[limb + 1..].iter().any(|&value| value != 0)
    }
}

/// Known-zero and known-one masks for one 1..=512-bit bitvector value.
///
/// Invariant: `known_zero & known_one == 0`, and both masks only carry bits
/// below `width`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KnownBits {
    width: u32,
    known_zero: BitMask,
    known_one: BitMask,
}

impl KnownBits {
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn known_zero(&self) -> BitMask {
        self.known_zero
    }

    #[must_use]
    pub const fn known_one(&self) -> BitMask {
        self.known_one
    }

    /// A value with no known bits.
    #[must_use]
    pub fn unknown(width: u32) -> Option<Self> {
        if !(1..=MAX_KNOWN_BITS_WIDTH).contains(&width) {
            return None;
        }
        Some(Self {
            width,
            known_zero: BitMask::ZERO,
            known_one: BitMask::ZERO,
        })
    }

    /// The exact bits of a `u64` payload zero-extended to `width`.
    #[must_use]
    pub fn constant_u64(value: u64, width: u32) -> Option<Self> {
        if !(1..=MAX_KNOWN_BITS_WIDTH).contains(&width) {
            return None;
        }
        if width <= 64 {
            let mask = width_mask_u64(width);
            let ones = value & mask;
            return Some(Self {
                width,
                known_zero: BitMask::from_u64(!ones & mask),
                known_one: BitMask::from_u64(ones),
            });
        }
        let ones = BitMask::from_u64(value).truncated(width);
        let zeros = BitMask::mask(width).xor(ones);
        Some(Self {
            width,
            known_zero: zeros,
            known_one: ones,
        })
    }

    /// Construct a value from masks, validating the range and disjointness
    /// invariant.
    #[must_use]
    pub fn from_masks(width: u32, known_zero: BitMask, known_one: BitMask) -> Option<Self> {
        if !(1..=MAX_KNOWN_BITS_WIDTH).contains(&width) {
            return None;
        }
        if known_zero.truncated(width) != known_zero
            || known_one.truncated(width) != known_one
            || known_zero.and(known_one).any()
        {
            return None;
        }
        Some(Self {
            width,
            known_zero,
            known_one,
        })
    }

    fn all_zero(width: u32) -> Self {
        Self {
            width,
            known_zero: BitMask::mask(width),
            known_one: BitMask::ZERO,
        }
    }

    fn all_one(width: u32) -> Self {
        Self {
            width,
            known_zero: BitMask::ZERO,
            known_one: BitMask::mask(width),
        }
    }

    #[must_use]
    pub fn is_constant(&self) -> bool {
        if self.width <= 64 {
            let mask = width_mask_u64(self.width);
            ((self.known_zero.low_u64() | self.known_one.low_u64()) & mask) == mask
        } else {
            self.known_zero.or(self.known_one) == BitMask::mask(self.width)
        }
    }

    pub(crate) fn has_known_bits(&self) -> bool {
        if self.width <= 64 {
            (self.known_zero.low_u64() | self.known_one.low_u64()) != 0
        } else {
            self.known_zero.any() || self.known_one.any()
        }
    }

    #[must_use]
    pub fn constant_u64_value(&self) -> Option<u64> {
        if self.width > 64 || !self.is_constant() {
            return None;
        }
        let mask = width_mask_u64(self.width);
        Some(self.known_one.low_u64() & mask)
    }

    #[must_use]
    pub fn known_mask(&self) -> BitMask {
        self.known_zero.or(self.known_one)
    }

    #[must_use]
    pub fn unknown_mask(&self) -> BitMask {
        BitMask::mask(self.width).xor(self.known_mask())
    }

    /// Zero-extend to a wider value; the new high bits are known zero.
    #[must_use]
    pub fn zero_extend(&self, width: u32) -> Option<Self> {
        if width < self.width || width > MAX_KNOWN_BITS_WIDTH {
            return None;
        }
        let added = BitMask::mask(width).xor(BitMask::mask(self.width));
        Some(Self {
            width,
            known_zero: self.known_zero.or(added),
            known_one: self.known_one,
        })
    }

    /// Extract `size` bits starting at `lsb`.
    #[must_use]
    pub fn extract(&self, lsb: u32, size: u32) -> Option<Self> {
        if size == 0 || size > MAX_KNOWN_BITS_WIDTH || lsb.checked_add(size)? > self.width {
            return None;
        }
        let zero = self.known_zero.shr(lsb).truncated(size);
        let one = self.known_one.shr(lsb).truncated(size);
        Some(Self {
            width: size,
            known_zero: zero,
            known_one: one,
        })
    }

    /// Concatenate `high` above `low`.
    #[must_use]
    pub fn concat(high: &Self, low: &Self) -> Option<Self> {
        let width = high.width.checked_add(low.width)?;
        if width > MAX_KNOWN_BITS_WIDTH {
            return None;
        }
        let shift = low.width;
        let zero = high.known_zero.shl(shift, width).or(low.known_zero);
        let one = high.known_one.shl(shift, width).or(low.known_one);
        Some(Self {
            width,
            known_zero: zero,
            known_one: one,
        })
    }

    /// Intersect the information of two sound equal-width abstract values.
    /// Returns `None` on width mismatch or contradictory known bits (which
    /// would imply the expression has no concrete value).
    #[must_use]
    pub fn refine_with(&self, other: &Self) -> Option<Self> {
        if self.width != other.width {
            return None;
        }
        if self.width <= 64 {
            let zero = self.known_zero.low_u64() | other.known_zero.low_u64();
            let one = self.known_one.low_u64() | other.known_one.low_u64();
            if zero & one & width_mask_u64(self.width) != 0 {
                return None;
            }
            return Some(Self {
                width: self.width,
                known_zero: BitMask::from_u64(zero),
                known_one: BitMask::from_u64(one),
            });
        }
        let zero = self.known_zero.or(other.known_zero);
        let one = self.known_one.or(other.known_one);
        if zero.and(one).any() {
            return None;
        }
        Some(Self {
            width: self.width,
            known_zero: zero,
            known_one: one,
        })
    }

    /// Bitwise XOR of two equal-width abstract values.
    #[must_use]
    pub fn xor(&self, other: &Self) -> Option<Self> {
        if self.width != other.width {
            return None;
        }
        let both_zero = self.known_zero.and(other.known_zero);
        let both_one = self.known_one.and(other.known_one);
        let different = self
            .known_zero
            .and(other.known_one)
            .or(self.known_one.and(other.known_zero));
        let zero = both_zero.or(both_one);
        Some(Self {
            width: self.width,
            known_zero: zero,
            known_one: different,
        })
    }

    /// True if some bit is known to be 0 in one operand and 1 in the other.
    #[must_use]
    pub fn provably_different(&self, other: &Self) -> bool {
        if self.width != other.width {
            return false;
        }
        if self.width <= 64 {
            let diff = (self.known_zero.low_u64() & other.known_one.low_u64())
                | (self.known_one.low_u64() & other.known_zero.low_u64());
            diff & width_mask_u64(self.width) != 0
        } else {
            self.known_zero
                .and(other.known_one)
                .or(self.known_one.and(other.known_zero))
                .any()
        }
    }

    /// True if both operands are fully known constants with the same value.
    #[must_use]
    pub fn provably_equal(&self, other: &Self) -> bool {
        self.width == other.width
            && self.is_constant()
            && other.is_constant()
            && self.known_one == other.known_one
    }

    /// Conservative unsigned interval `[min, max]` for widths through 64.
    #[must_use]
    pub fn unsigned_bounds_u64(&self) -> Option<(u64, u64)> {
        if !(1..=64).contains(&self.width) {
            return None;
        }
        let mask = width_mask_u64(self.width);
        let min = self.known_one.low_u64() & mask;
        let max = !self.known_zero.low_u64() & mask;
        Some((min, max))
    }

    /// Conservative signed two's-complement interval for widths through 64.
    #[must_use]
    pub fn signed_bounds_i128(&self) -> Option<(i128, i128)> {
        if !(1..=64).contains(&self.width) {
            return None;
        }
        let sign_index = self.width - 1;
        let lower_mask = if self.width == 1 {
            0
        } else {
            width_mask_u64(self.width - 1)
        };
        let lower_min = i128::from(self.known_one.low_u64() & lower_mask);
        let lower_max = i128::from(!self.known_zero.low_u64() & lower_mask);
        let base = 1i128 << sign_index;
        let sign_zero = self.known_zero.bit(sign_index);
        let sign_one = self.known_one.bit(sign_index);
        let min = if sign_zero {
            lower_min
        } else {
            lower_min - base
        };
        let max = if sign_one {
            lower_max - base
        } else {
            lower_max
        };
        Some((min, max))
    }

    fn widen_pair(a: &Self, b: &Self) -> Option<(Self, Self, u32)> {
        let width = a.width.max(b.width);
        let a = if a.width == width {
            *a
        } else {
            a.zero_extend(width)?
        };
        let b = if b.width == width {
            *b
        } else {
            b.zero_extend(width)?
        };
        Some((a, b, width))
    }

    fn bit_possibilities(&self, index: u32) -> u8 {
        // bit 0: value 0 possible, bit 1: value 1 possible.
        if self.known_zero.bit(index) {
            1
        } else if self.known_one.bit(index) {
            2
        } else {
            3
        }
    }

    fn bitwise_and(a: &Self, b: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(a, b)?;
        if width <= 64 {
            return Some(Self {
                width,
                known_zero: BitMask::from_u64(a.known_zero.low_u64() | b.known_zero.low_u64()),
                known_one: BitMask::from_u64(a.known_one.low_u64() & b.known_one.low_u64()),
            });
        }
        let zero = a.known_zero.or(b.known_zero);
        let one = a.known_one.and(b.known_one);
        Some(Self {
            width,
            known_zero: zero,
            known_one: one,
        })
    }

    fn bitwise_or(a: &Self, b: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(a, b)?;
        if width <= 64 {
            return Some(Self {
                width,
                known_zero: BitMask::from_u64(a.known_zero.low_u64() & b.known_zero.low_u64()),
                known_one: BitMask::from_u64(a.known_one.low_u64() | b.known_one.low_u64()),
            });
        }
        let zero = a.known_zero.and(b.known_zero);
        let one = a.known_one.or(b.known_one);
        Some(Self {
            width,
            known_zero: zero,
            known_one: one,
        })
    }

    fn bitwise_xor(a: &Self, b: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(a, b)?;
        if width <= 64 {
            let az = a.known_zero.low_u64();
            let ao = a.known_one.low_u64();
            let bz = b.known_zero.low_u64();
            let bo = b.known_one.low_u64();
            let zero = (az & bz) | (ao & bo);
            let one = (az & bo) | (ao & bz);
            return Some(Self {
                width,
                known_zero: BitMask::from_u64(zero),
                known_one: BitMask::from_u64(one),
            });
        }
        a.xor(&b)
    }

    fn add(a: &Self, b: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(a, b)?;
        if !a.has_known_bits() || !b.has_known_bits() {
            return Self::unknown(width);
        }
        if width <= 64 {
            if let (Some(va), Some(vb)) = (a.constant_u64_value(), b.constant_u64_value()) {
                return Self::constant_u64(va.wrapping_add(vb), width);
            }
        }
        let mut zero = [0u64; LIMBS];
        let mut one = [0u64; LIMBS];
        let mut carry = 1u8; // bit 0 = carry 0 possible
        for index in 0..width {
            let ap = a.bit_possibilities(index);
            let bp = b.bit_possibilities(index);
            let mut sums = 0u8;
            let mut carries = 0u8;
            for av in 0..=1u8 {
                if ap & (1 << av) == 0 {
                    continue;
                }
                for bv in 0..=1u8 {
                    if bp & (1 << bv) == 0 {
                        continue;
                    }
                    for cv in 0..=1u8 {
                        if carry & (1 << cv) == 0 {
                            continue;
                        }
                        let sum = av ^ bv ^ cv;
                        let next = (av & bv) | (cv & (av ^ bv));
                        sums |= 1 << sum;
                        carries |= 1 << next;
                    }
                }
            }
            let limb = (index / 64) as usize;
            let bit = 1u64 << (index % 64);
            if sums == 1 {
                zero[limb] |= bit;
            } else if sums == 2 {
                one[limb] |= bit;
            }
            carry = carries;
        }
        Some(Self {
            width,
            known_zero: BitMask(zero),
            known_one: BitMask(one),
        })
    }

    fn sub(a: &Self, b: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(a, b)?;
        if !a.has_known_bits() || !b.has_known_bits() {
            return Self::unknown(width);
        }
        if width <= 64 {
            if let (Some(va), Some(vb)) = (a.constant_u64_value(), b.constant_u64_value()) {
                return Self::constant_u64(va.wrapping_sub(vb), width);
            }
        }
        let mut zero = [0u64; LIMBS];
        let mut one = [0u64; LIMBS];
        let mut borrow = 1u8; // bit 0 = borrow 0 possible
        for index in 0..width {
            let ap = a.bit_possibilities(index);
            let bp = b.bit_possibilities(index);
            let mut diffs = 0u8;
            let mut borrows = 0u8;
            for av in 0..=1u8 {
                if ap & (1 << av) == 0 {
                    continue;
                }
                for bv in 0..=1u8 {
                    if bp & (1 << bv) == 0 {
                        continue;
                    }
                    for bv_in in 0..=1u8 {
                        if borrow & (1 << bv_in) == 0 {
                            continue;
                        }
                        let diff = av ^ bv ^ bv_in;
                        let next = (!av & (bv | bv_in)) | (bv & bv_in);
                        diffs |= 1 << diff;
                        borrows |= 1 << next;
                    }
                }
            }
            let limb = (index / 64) as usize;
            let bit = 1u64 << (index % 64);
            if diffs == 1 {
                zero[limb] |= bit;
            } else if diffs == 2 {
                one[limb] |= bit;
            }
            borrow = borrows;
        }
        Some(Self {
            width,
            known_zero: BitMask(zero),
            known_one: BitMask(one),
        })
    }

    fn trailing_known_zeros(&self) -> u32 {
        let mut count = 0;
        while count < self.width && self.known_zero.bit(count) {
            count += 1;
        }
        count
    }

    fn mul(a: &Self, b: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(a, b)?;
        if width <= 64 {
            if let (Some(va), Some(vb)) = (a.constant_u64_value(), b.constant_u64_value()) {
                return Self::constant_u64(va.wrapping_mul(vb), width);
            }
        }
        let zeros = a
            .trailing_known_zeros()
            .saturating_add(b.trailing_known_zeros())
            .min(width);
        let mut known_zero = BitMask::ZERO;
        for index in 0..zeros {
            known_zero.set(index, true);
        }
        Some(Self {
            width,
            known_zero,
            known_one: BitMask::ZERO,
        })
    }

    fn shift_constant(&self, kind: ShiftKind, amount: u64) -> Option<Self> {
        let width = self.width;
        let full = BitMask::mask(width);
        if amount >= u64::from(width) {
            return match kind {
                ShiftKind::Left | ShiftKind::LogicalRight => Some(Self::all_zero(width)),
                ShiftKind::ArithmeticRight => {
                    let sign = width - 1;
                    if self.known_zero.bit(sign) {
                        Some(Self::all_zero(width))
                    } else if self.known_one.bit(sign) {
                        Some(Self::all_one(width))
                    } else {
                        Self::unknown(width)
                    }
                }
            };
        }
        let amount = amount as u32;
        match kind {
            ShiftKind::Left => {
                let low = BitMask::mask(amount);
                let zero = self.known_zero.shl(amount, width).or(low);
                let one = self.known_one.shl(amount, width);
                Some(Self {
                    width,
                    known_zero: zero,
                    known_one: one,
                })
            }
            ShiftKind::LogicalRight => {
                let high = full.xor(BitMask::mask(width - amount));
                let zero = self.known_zero.shr(amount).or(high).truncated(width);
                let one = self.known_one.shr(amount).truncated(width);
                Some(Self {
                    width,
                    known_zero: zero,
                    known_one: one,
                })
            }
            ShiftKind::ArithmeticRight => {
                let low_width = width - amount;
                let high = full.xor(BitMask::mask(low_width));
                let shifted_zero = self.known_zero.shr(amount).truncated(low_width);
                let shifted_one = self.known_one.shr(amount).truncated(low_width);
                let sign = width - 1;
                if self.known_zero.bit(sign) {
                    let zero = shifted_zero.or(high);
                    Some(Self {
                        width,
                        known_zero: zero,
                        known_one: shifted_one,
                    })
                } else if self.known_one.bit(sign) {
                    let one = shifted_one.or(high);
                    Some(Self {
                        width,
                        known_zero: shifted_zero,
                        known_one: one,
                    })
                } else {
                    Some(Self {
                        width,
                        known_zero: shifted_zero,
                        known_one: shifted_one,
                    })
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ShiftKind {
    Left,
    LogicalRight,
    ArithmeticRight,
}

fn width_mask_u64(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn constant_shift_amount(amount: &KnownBits) -> Option<u64> {
    if !amount.is_constant() {
        return None;
    }
    if amount.width <= 64 {
        return amount.constant_u64_value();
    }
    // Any bit at 16 or above makes the amount at least 65,536, beyond every
    // supported value width (<= 512); return the saturation value directly.
    if amount.known_one.any_at_or_above(16) {
        return Some(u64::from(MAX_KNOWN_BITS_WIDTH));
    }
    Some(amount.known_one.low_u64() & 0xffff)
}

/// Transfer one DAG operator from child cached abstract values. Returns `None`
/// when the operator is not a 1..=512-bit scalar bitvector expression or its
/// shape is not one whose bitvector semantics this analysis understands.
pub(crate) fn analyze_op(dag: &ExprDag, op: &DagOp) -> Option<KnownBits> {
    let known = |id: DagNodeId| dag.known_bits_ref(id);
    let binary_width = |a: DagNodeId, b: DagNodeId| -> Option<u32> {
        let wa = known(a)?.width;
        let wb = known(b)?.width;
        Some(wa.max(wb))
    };
    match op {
        DagOp::Const { val, size } => KnownBits::constant_u64(*val, *size),
        DagOp::Var { sort, .. } => match sort {
            Sort::BitVector(width) => KnownBits::unknown(*width),
            _ => None,
        },
        DagOp::And(a, b) => KnownBits::bitwise_and(known(*a)?, known(*b)?),
        DagOp::Or(a, b) => KnownBits::bitwise_or(known(*a)?, known(*b)?),
        DagOp::Xor(a, b) => KnownBits::bitwise_xor(known(*a)?, known(*b)?),
        DagOp::Add(a, b) => KnownBits::add(known(*a)?, known(*b)?),
        DagOp::Sub(a, b) => KnownBits::sub(known(*a)?, known(*b)?),
        DagOp::Mul(a, b) => KnownBits::mul(known(*a)?, known(*b)?),
        DagOp::Udiv(a, b) | DagOp::Urem(a, b) => {
            let width = binary_width(*a, *b)?;
            KnownBits::unknown(width)
        }
        DagOp::Sdiv(a, b) | DagOp::Srem(a, b) | DagOp::Smod(a, b) => {
            let a = known(*a)?;
            let b = known(*b)?;
            (a.width == b.width).then(|| KnownBits::unknown(a.width))?
        }
        DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
            let a = known(*a)?;
            let b = known(*b)?;
            if a.width != b.width {
                return None;
            }
            let kind = match op {
                DagOp::Shl(..) => ShiftKind::Left,
                DagOp::Lshr(..) => ShiftKind::LogicalRight,
                _ => ShiftKind::ArithmeticRight,
            };
            if let Some(amount) = constant_shift_amount(&b) {
                a.shift_constant(kind, amount)
            } else if a.known_zero == BitMask::mask(a.width) {
                Some(KnownBits::all_zero(a.width))
            } else {
                KnownBits::unknown(a.width)
            }
        }
        DagOp::Eq(..)
        | DagOp::Neq(..)
        | DagOp::Ult(..)
        | DagOp::Ule(..)
        | DagOp::Slt(..)
        | DagOp::Sle(..)
        | DagOp::Sgt(..) => KnownBits::unknown(1),
        DagOp::Extract { expr, lsb, size } => known(*expr)?.extract(*lsb, *size),
        DagOp::Concat(a, b) => KnownBits::concat(known(*a)?, known(*b)?),
        DagOp::Ite { cond, t, f } => {
            let cond = known(*cond)?;
            if cond.width != 1 {
                return None;
            }
            let t = known(*t)?;
            let f = known(*f)?;
            let width = t.width.max(f.width);
            let t = if t.width == width {
                *t
            } else {
                t.zero_extend(width)?
            };
            let f = if f.width == width {
                *f
            } else {
                f.zero_extend(width)?
            };
            if cond.is_constant() {
                Some(if cond.constant_u64_value()? & 1 == 1 {
                    t
                } else {
                    f
                })
            } else {
                let zero = t.known_zero.and(f.known_zero);
                let one = t.known_one.and(f.known_one);
                Some(KnownBits {
                    width,
                    known_zero: zero,
                    known_one: one,
                })
            }
        }
        DagOp::FAdd(..)
        | DagOp::FSub(..)
        | DagOp::FMul(..)
        | DagOp::FDiv(..)
        | DagOp::FNeg(..)
        | DagOp::FAbs(..)
        | DagOp::FSqrt(..)
        | DagOp::FEq(..)
        | DagOp::FNeq(..)
        | DagOp::FLt(..)
        | DagOp::FLe(..)
        | DagOp::FIsNan(..)
        | DagOp::FConvert(..)
        | DagOp::FpBitcast(..)
        | DagOp::FpEval { .. }
        | DagOp::ArraySelect { .. }
        | DagOp::ArrayStore { .. } => None,
    }
}

/// Analyze a standalone expression with a fresh persistent DAG.
#[must_use]
pub fn analyze_known_bits(expr: &SymExpr) -> Option<KnownBits> {
    let mut aig = crate::aig::AigManager::new();
    let root = aig.intern_simplified_root(expr).ok()?;
    aig.dag_known_bits(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_masks_cover_512_bits_across_limbs() {
        let full = BitMask::mask(512);
        assert_eq!(full.count_ones(), 512);
        assert!(full.bit(0) && full.bit(63) && full.bit(64) && full.bit(511));
        let mut one = BitMask::ZERO;
        one.set(300, true);
        assert!(one.bit(300));
        assert!(!one.bit(299));

        let zero = KnownBits::unknown(512).unwrap().known_zero;
        let wide = KnownBits::from_masks(512, zero, one).unwrap();
        assert_eq!(wide.width, 512);
        let extracted = wide.extract(290, 20).unwrap();
        assert_eq!(extracted.width, 20);
        assert!(extracted.known_one.bit(10));
        assert!(!extracted.known_one.bit(9));

        let low = KnownBits::constant_u64(0x12, 8).unwrap();
        let high = KnownBits::constant_u64(0x34, 8).unwrap();
        let joined = KnownBits::concat(&high, &low).unwrap();
        assert_eq!(joined.constant_u64_value(), Some(0x3412));
        assert_eq!(joined.width, 16);
    }

    #[test]
    fn bounds_are_sound_for_every_small_abstract_value() {
        for width in 1..=4u32 {
            let states = 3usize.pow(width);
            for encoded in 0..states {
                let mut code = encoded;
                let mut zero = BitMask::ZERO;
                let mut one = BitMask::ZERO;
                for bit in 0..width {
                    match code % 3 {
                        0 => {}
                        1 => zero.set(bit, true),
                        _ => one.set(bit, true),
                    }
                    code /= 3;
                }
                let kb = KnownBits::from_masks(width, zero, one).unwrap();
                let (umin, umax) = kb.unsigned_bounds_u64().unwrap();
                let (smin, smax) = kb.signed_bounds_i128().unwrap();
                for concrete in 0..(1u64 << width) {
                    let mut matches = true;
                    for bit in 0..width {
                        let value = (concrete >> bit) & 1 == 1;
                        if (zero.bit(bit) && value) || (one.bit(bit) && !value) {
                            matches = false;
                            break;
                        }
                    }
                    if matches {
                        assert!(umin <= concrete && concrete <= umax);
                        let signed_value = if concrete < (1u64 << (width - 1)) {
                            i128::from(concrete)
                        } else {
                            i128::from(concrete) - (1i128 << width)
                        };
                        assert!(smin <= signed_value && signed_value <= smax);
                    }
                }
            }
        }
    }

    #[test]
    fn wide_constant_shifts_keep_their_extended_masks() {
        let unknown = KnownBits::unknown(512).unwrap();
        let shl = unknown.shift_constant(ShiftKind::Left, 4).unwrap();
        for bit in 0..4 {
            assert!(shl.known_zero.bit(bit));
        }
        assert!(!shl.known_zero.bit(4));
        let lshr = unknown.shift_constant(ShiftKind::LogicalRight, 4).unwrap();
        for bit in 508..512 {
            assert!(lshr.known_zero.bit(bit));
        }
        assert!(!lshr.known_zero.bit(507));

        let mut sign_one = BitMask::ZERO;
        sign_one.set(511, true);
        let negative = KnownBits::from_masks(512, BitMask::ZERO, sign_one).unwrap();
        let ashr = negative
            .shift_constant(ShiftKind::ArithmeticRight, 4)
            .unwrap();
        for bit in 507..512 {
            assert!(ashr.known_one.bit(bit));
        }
        assert!(!ashr.known_one.bit(506));
    }

    #[test]
    fn bounds_and_invariants_cover_boundary_widths() {
        for width in [1u32, 2, 8, 32, 64] {
            let unknown = KnownBits::unknown(width).unwrap();
            let (umin, umax) = unknown.unsigned_bounds_u64().unwrap();
            assert_eq!(umin, 0);
            assert_eq!(umax, width_mask_u64(width));
            let (smin, smax) = unknown.signed_bounds_i128().unwrap();
            assert_eq!(smin, -(1i128 << (width - 1)));
            assert_eq!(smax, (1i128 << (width - 1)) - 1);
        }
        let sign_one = KnownBits::constant_u64(1u64 << 63, 64).unwrap();
        assert_eq!(
            sign_one.signed_bounds_i128(),
            Some((i128::from(i64::MIN), i128::from(i64::MIN)))
        );
        let sign_zero = KnownBits::constant_u64((1u64 << 63) - 1, 64).unwrap();
        assert_eq!(
            sign_zero.signed_bounds_i128(),
            Some((i128::from(i64::MAX), i128::from(i64::MAX)))
        );
        assert!(KnownBits::unknown(0).is_none());
        assert!(KnownBits::unknown(513).is_none());
        assert!(KnownBits::from_masks(4, BitMask::from_u64(0b10000), BitMask::ZERO).is_none());
        assert!(KnownBits::from_masks(4, BitMask::from_u64(1), BitMask::from_u64(1)).is_none());
        let wide = KnownBits::constant_u64(1, 64).unwrap();
        let extended = wide.zero_extend(512).unwrap();
        assert!(extended.known_zero.bit(64));
        assert!(extended.known_zero.bit(511));
        assert!(extended.known_one.bit(0));
    }

    fn contains_small(k: KnownBits, value: u64) -> bool {
        value & k.known_zero().low_u64() == 0 && !value & k.known_one().low_u64() == 0
    }

    fn small_states(width: u32) -> Vec<(KnownBits, Vec<u64>)> {
        let mut states = Vec::new();
        let limit = 1u64 << width;
        for zero in 0..limit {
            for one in 0..limit {
                let k =
                    KnownBits::from_masks(width, BitMask::from_u64(zero), BitMask::from_u64(one));
                assert_eq!(k.is_some(), zero & one == 0);
                if let Some(k) = k {
                    let values: Vec<_> = (0..limit).filter(|&x| contains_small(k, x)).collect();
                    assert!(!values.is_empty());
                    states.push((k, values));
                }
            }
        }
        states
    }

    fn check_intersection(a: &KnownBits, xs: &[u64], b: &KnownBits, ys: &[u64]) {
        let intersection = a.refine_with(b);
        if a.width() != b.width() {
            assert!(intersection.is_none());
            return;
        }
        assert_eq!(intersection.is_some(), xs.iter().any(|x| ys.contains(x)));
        if let Some(k) = intersection {
            assert_eq!(k.width(), a.width());
            for x in 0..1u64 << a.width() {
                assert_eq!(contains_small(k, x), xs.contains(&x) && ys.contains(&x));
            }
        }
    }

    fn check_transfers(a: &KnownBits, xs: &[u64], b: &KnownBits, ys: &[u64]) -> usize {
        let width = a.width().max(b.width());
        let mask = (1u64 << width) - 1;
        let transfers = [
            KnownBits::add(a, b),
            KnownBits::sub(a, b),
            KnownBits::mul(a, b),
            KnownBits::bitwise_and(a, b),
            KnownBits::bitwise_or(a, b),
            KnownBits::bitwise_xor(a, b),
        ]
        .map(Option::unwrap);
        let mut checked = 0;
        for &x in xs {
            for &y in ys {
                let results = [x + y, x.wrapping_sub(y), x * y, x & y, x | y, x ^ y];
                for (k, value) in transfers.iter().zip(results) {
                    assert_eq!(k.width(), width);
                    assert!(
                        contains_small(*k, value & mask),
                        "{a:?}, {b:?}, {x}, {y}, {k:?}"
                    );
                }
                checked += 1;
            }
        }
        checked
    }

    // Exercise the transfer functions directly, before simplification or range reduction.
    #[test]
    fn every_small_mask_pair_preserves_concrete_results_and_exact_intersections() {
        let states: Vec<_> = (1..=4).flat_map(small_states).collect();
        assert_eq!(states.len(), 120);
        let mut checked = 0;
        for (a, xs) in &states {
            for (b, ys) in &states {
                check_intersection(a, xs, b, ys);
                checked += check_transfers(a, xs, b, ys);
            }
        }
        assert_eq!(checked, 115_600);
    }
}
