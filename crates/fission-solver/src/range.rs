//! Modular interval abstract domain for bitvectors.
//!
//! `RangeValue` is a context-independent set of 1..=64-bit unsigned values:
//! empty (bottom), full, a contiguous interval, or a wrapped interval
//! `[lower, 2^w - 1] union [0, upper]`. Arithmetic transfer functions operate
//! modulo `2^w` using wider intermediates so 64-bit boundaries stay sound.

use crate::ast::{Sort, SymExpr};
use crate::expr_dag::ExprDag;
use crate::known_bits::{BitMask, KnownBits};
use crate::validate::{DagNodeId, DagOp};

pub const MAX_RANGE_WIDTH: u32 = 64;
/// Reduced-product refinement between known bits and ranges runs once per
/// canonical node; no fixpoint loop is attempted.
pub const REDUCED_PRODUCT_ROUNDS: usize = 1;

/// Canonical set representation; `RangeValue` enforces the width/order
/// invariants when constructed through its public API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModularRange {
    Empty,
    Full,
    Interval { lower: u64, upper: u64 },
    Wrapped { lower: u64, upper: u64 },
}

/// A width-tagged modular range. Fields are private so the representation
/// invariants cannot be bypassed by callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RangeValue {
    width: u32,
    range: ModularRange,
}

fn width_last(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn width_modulus(width: u32) -> u128 {
    1u128 << width
}

fn valid_width(width: u32) -> bool {
    (1..=MAX_RANGE_WIDTH).contains(&width)
}

impl RangeValue {
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub fn range(&self) -> ModularRange {
        self.range
    }

    #[must_use]
    pub fn empty(width: u32) -> Option<Self> {
        valid_width(width).then_some(Self {
            width,
            range: ModularRange::Empty,
        })
    }

    #[must_use]
    pub fn full(width: u32) -> Option<Self> {
        valid_width(width).then_some(Self {
            width,
            range: ModularRange::Full,
        })
    }

    #[must_use]
    pub fn singleton(value: u64, width: u32) -> Option<Self> {
        if !valid_width(width) {
            return None;
        }
        Some(Self {
            width,
            range: ModularRange::Interval {
                lower: value & width_last(width),
                upper: value & width_last(width),
            },
        })
    }

    #[must_use]
    pub fn from_interval(lower: u64, upper: u64, width: u32) -> Option<Self> {
        if !valid_width(width) || lower > upper || upper > width_last(width) {
            return None;
        }
        if lower == 0 && upper == width_last(width) {
            return Self::full(width);
        }
        Some(Self {
            width,
            range: ModularRange::Interval { lower, upper },
        })
    }

    #[must_use]
    pub fn from_wrapped(lower: u64, upper: u64, width: u32) -> Option<Self> {
        if !valid_width(width)
            || lower <= upper
            || lower > width_last(width)
            || upper > width_last(width)
        {
            return None;
        }
        if lower == upper + 1 {
            return Self::full(width);
        }
        Some(Self {
            width,
            range: ModularRange::Wrapped { lower, upper },
        })
    }

    #[must_use]
    pub fn from_modular_range(width: u32, range: ModularRange) -> Option<Self> {
        if !valid_width(width) {
            return None;
        }
        match range {
            ModularRange::Empty => Self::empty(width),
            ModularRange::Full => Self::full(width),
            ModularRange::Interval { lower, upper } => Self::from_interval(lower, upper, width),
            ModularRange::Wrapped { lower, upper } => Self::from_wrapped(lower, upper, width),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self.range, ModularRange::Empty)
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        matches!(self.range, ModularRange::Full)
    }

    #[must_use]
    pub fn singleton_value(&self) -> Option<u64> {
        match self.range {
            ModularRange::Interval { lower, upper } if lower == upper => Some(lower),
            _ => None,
        }
    }

    #[must_use]
    pub fn contains(&self, value: u64) -> bool {
        if !valid_width(self.width) {
            return false;
        }
        let value = value & width_last(self.width);
        match self.range {
            ModularRange::Empty => false,
            ModularRange::Full => true,
            ModularRange::Interval { lower, upper } => lower <= value && value <= upper,
            ModularRange::Wrapped { lower, upper } => value >= lower || value <= upper,
        }
    }

    fn pieces(&self) -> ([(u64, u64); 2], usize) {
        let last = width_last(self.width);
        match self.range {
            ModularRange::Empty => ([(0, 0); 2], 0),
            ModularRange::Full => ([(0, last), (0, 0)], 1),
            ModularRange::Interval { lower, upper } => ([(lower, upper), (0, 0)], 1),
            ModularRange::Wrapped { lower, upper } => ([(0, upper), (lower, last)], 2),
        }
    }

    fn from_pieces(width: u32, mut list: [(u64, u64); 8], count: usize) -> Option<Self> {
        if count == 0 {
            return Self::empty(width);
        }
        let slice = &mut list[..count];
        slice.sort_unstable_by_key(|&(start, _)| start);
        let last = width_last(width);
        let mut merged = [(0u64, 0u64); 8];
        let mut merged_count = 0usize;
        for &(start, end) in slice.iter() {
            if merged_count > 0 {
                let (prev_start, prev_end) = merged[merged_count - 1];
                if u128::from(start) <= u128::from(prev_end) + 1 {
                    if end > prev_end {
                        merged[merged_count - 1] = (prev_start, end);
                    }
                    continue;
                }
            }
            merged[merged_count] = (start, end);
            merged_count += 1;
        }
        if merged_count == 1 {
            let (start, end) = merged[0];
            return if start == 0 && end == last {
                Self::full(width)
            } else {
                Self::from_interval(start, end, width)
            };
        }
        // Circular interval hull: drop the largest missing circular gap and
        // keep the complementary arc. This stays sound even when the exact
        // union is discontinuous, and retains far more range information than
        // falling back to Full.
        let modulus = width_modulus(width);
        let mut best_gap = 0u128;
        let mut best_index = merged_count - 1;
        for index in 0..merged_count {
            let end = u128::from(merged[index].1);
            let next_start = if index + 1 < merged_count {
                u128::from(merged[index + 1].0)
            } else {
                u128::from(merged[0].0) + modulus
            };
            let gap = next_start.saturating_sub(end + 1);
            if gap > best_gap {
                best_gap = gap;
                best_index = index;
            }
        }
        let next = (best_index + 1) % merged_count;
        let arc_start = merged[next].0;
        let arc_end = merged[best_index].1;
        if best_index == merged_count - 1 {
            Self::from_interval(arc_start, arc_end, width)
        } else {
            Self::from_wrapped(arc_start, arc_end, width)
        }
    }

    /// Conservative set union.
    #[must_use]
    pub fn union(&self, other: &Self) -> Option<Self> {
        if self.width != other.width {
            return None;
        }
        let (left, left_count) = self.pieces();
        let (right, right_count) = other.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut count = 0usize;
        for piece in left
            .iter()
            .take(left_count)
            .chain(right.iter().take(right_count))
        {
            list[count] = *piece;
            count += 1;
        }
        Self::from_pieces(self.width, list, count)
    }

    /// True when no concrete value can belong to both ranges.
    #[must_use]
    pub fn disjoint(&self, other: &Self) -> Option<bool> {
        if self.width != other.width {
            return None;
        }
        let (left, left_count) = self.pieces();
        let (right, right_count) = other.pieces();
        for a in left.iter().take(left_count) {
            for b in right.iter().take(right_count) {
                if a.0 <= b.1 && b.0 <= a.1 {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// True when every concrete value in `self` is also in `other`.
    #[must_use]
    pub fn is_subset_of(&self, other: &Self) -> Option<bool> {
        if self.width != other.width {
            return None;
        }
        let (mine, my_count) = self.pieces();
        let (theirs, their_count) = other.pieces();
        if my_count == 0 {
            return Some(true);
        }
        if their_count == 0 {
            return Some(false);
        }
        let contained = |lower: u64, upper: u64| {
            theirs
                .iter()
                .take(their_count)
                .any(|&(other_lower, other_upper)| other_lower <= lower && upper <= other_upper)
        };
        Some(
            mine.iter()
                .take(my_count)
                .all(|&(lower, upper)| contained(lower, upper)),
        )
    }

    /// Intersection of two same-width ranges. Returns `None` when the exact
    /// intersection needs more pieces than one modular range can represent
    /// (or when no sound representable result stays a subset of both inputs).
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Option<Self> {
        if self.width != other.width {
            return None;
        }
        let (left, left_count) = self.pieces();
        let (right, right_count) = other.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut count = 0usize;
        for a in left.iter().take(left_count) {
            for b in right.iter().take(right_count) {
                let lower = a.0.max(b.0);
                let upper = a.1.min(b.1);
                if lower <= upper {
                    if count >= list.len() {
                        return None;
                    }
                    list[count] = (lower, upper);
                    count += 1;
                }
            }
        }
        let candidate = Self::from_pieces(self.width, list, count)?;
        if candidate.is_subset_of(self) == Some(true) && candidate.is_subset_of(other) == Some(true)
        {
            Some(candidate)
        } else {
            None
        }
    }

    #[must_use]
    pub fn unsigned_bounds_u64(&self) -> Option<(u64, u64)> {
        match self.range {
            ModularRange::Empty => None,
            ModularRange::Full | ModularRange::Wrapped { .. } => Some((0, width_last(self.width))),
            ModularRange::Interval { lower, upper } => Some((lower, upper)),
        }
    }

    #[must_use]
    pub fn signed_bounds_i128(&self) -> Option<(i128, i128)> {
        let pieces = self.pieces();
        if pieces.1 == 0 {
            return None;
        }
        let sign_bit = 1u64 << (self.width - 1);
        let modulus = 1i128 << self.width;
        let mut min = i128::MAX;
        let mut max = i128::MIN;
        for &(lower, upper) in pieces.0.iter().take(pieces.1) {
            if lower < sign_bit {
                let high = upper.min(sign_bit - 1);
                min = min.min(i128::from(lower));
                max = max.max(i128::from(high));
            }
            if upper >= sign_bit {
                let low = lower.max(sign_bit);
                let signed_low = i128::from(low) - modulus;
                let signed_high = i128::from(upper) - modulus;
                min = min.min(signed_low);
                max = max.max(signed_high);
            }
        }
        Some((min, max))
    }

    /// Zero-extend to a wider width (new high bits are zero).
    #[must_use]
    pub fn zero_extend(&self, width: u32) -> Option<Self> {
        if width < self.width || !valid_width(width) {
            return None;
        }
        if width == self.width {
            return Some(*self);
        }
        match self.range {
            ModularRange::Empty => Self::empty(width),
            ModularRange::Full => Self::from_interval(0, width_last(self.width), width),
            ModularRange::Interval { lower, upper } => Self::from_interval(lower, upper, width),
            // Zero-extension keeps every value below 2^self.width; the
            // wrapped pieces' interval hull preserves those new high zero bits.
            ModularRange::Wrapped { .. } => Self::from_interval(0, width_last(self.width), width),
        }
    }

    /// Convert a range to the bits known across every value in the set.
    #[must_use]
    pub fn to_known_bits(&self) -> Option<KnownBits> {
        if self.is_empty() {
            return None;
        }
        let mut known_zero = BitMask::ZERO;
        let mut known_one = BitMask::ZERO;
        let (pieces, count) = self.pieces();
        for bit in 0..self.width {
            let mut can_zero = false;
            let mut can_one = false;
            for &(lower, upper) in pieces.iter().take(count) {
                can_zero |= interval_has_bit(lower, upper, bit, false);
                can_one |= interval_has_bit(lower, upper, bit, true);
            }
            if !can_one {
                known_zero.set(bit, true);
            }
            if !can_zero {
                known_one.set(bit, true);
            }
        }
        KnownBits::from_masks(self.width, known_zero, known_one)
    }

    /// Derive a conservative range from known bits.
    #[must_use]
    pub fn from_known_bits(known: &KnownBits) -> Option<Self> {
        if !(1..=64).contains(&known.width()) {
            return None;
        }
        let (min, max) = known.unsigned_bounds_u64()?;
        Self::from_interval(min, max, known.width())
    }

    /// All residues of the integer span `[lower, upper]` modulo `2^width`.
    fn from_unsigned_span(lower: u128, upper: u128, width: u32) -> Option<Self> {
        if !valid_width(width) || lower > upper {
            return None;
        }
        let modulus = width_modulus(width);
        let length = upper - lower + 1;
        if length >= modulus {
            return Self::full(width);
        }
        let start = (lower % modulus) as u64;
        let end = (upper % modulus) as u64;
        if lower / modulus == upper / modulus {
            Self::from_interval(start, end, width)
        } else {
            Self::from_wrapped(start, end, width)
        }
    }

    /// All residues of the signed integer span `[lower, upper]` modulo
    /// `2^width`.
    fn from_signed_span(lower: i128, upper: i128, width: u32) -> Option<Self> {
        if !valid_width(width) || lower > upper {
            return None;
        }
        let modulus = 1i128 << width;
        let length = upper - lower + 1;
        if length >= modulus {
            return Self::full(width);
        }
        let start = lower.rem_euclid(modulus) as u64;
        let end = upper.rem_euclid(modulus) as u64;
        if lower.div_euclid(modulus) == upper.div_euclid(modulus) {
            Self::from_interval(start, end, width)
        } else {
            Self::from_wrapped(start, end, width)
        }
    }

    fn widen_pair(a: &Self, b: &Self) -> Option<(Self, Self, u32)> {
        let width = a.width.max(b.width);
        if !valid_width(width) {
            return None;
        }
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

    fn add_pair(a: (u64, u64), b: (u64, u64), width: u32) -> Option<Self> {
        Self::from_unsigned_span(
            u128::from(a.0) + u128::from(b.0),
            u128::from(a.1) + u128::from(b.1),
            width,
        )
    }

    fn sub_pair(a: (u64, u64), b: (u64, u64), width: u32) -> Option<Self> {
        let min = i128::from(a.0) - i128::from(b.1);
        let max = i128::from(a.1) - i128::from(b.0);
        Self::from_signed_span(min, max, width)
    }

    fn mul_pair(a: (u64, u64), b: (u64, u64), width: u32) -> Option<Self> {
        let min = u128::from(a.0) * u128::from(b.0);
        let max = u128::from(a.1) * u128::from(b.1);
        Self::from_unsigned_span(min, max, width)
    }

    fn combine_pairs(
        a: &Self,
        b: &Self,
        width: u32,
        f: fn((u64, u64), (u64, u64), u32) -> Option<Self>,
    ) -> Option<Self> {
        let (a_pieces, a_count) = a.pieces();
        let (b_pieces, b_count) = b.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut count = 0usize;
        for a_piece in a_pieces.iter().take(a_count) {
            for b_piece in b_pieces.iter().take(b_count) {
                let result = f(*a_piece, *b_piece, width)?;
                let (pieces, piece_count) = result.pieces();
                for piece in pieces.iter().take(piece_count) {
                    if count >= list.len() {
                        return Self::full(width);
                    }
                    list[count] = *piece;
                    count += 1;
                }
            }
        }
        Self::from_pieces(width, list, count)
    }

    fn add(&self, other: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(self, other)?;
        Self::combine_pairs(&a, &b, width, Self::add_pair)
    }

    fn sub(&self, other: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(self, other)?;
        Self::combine_pairs(&a, &b, width, Self::sub_pair)
    }

    fn mul(&self, other: &Self) -> Option<Self> {
        let (a, b, width) = Self::widen_pair(self, other)?;
        Self::combine_pairs(&a, &b, width, Self::mul_pair)
    }

    fn shl(&self, amount: u64) -> Option<Self> {
        let width = self.width;
        if amount >= u64::from(width) {
            return Self::singleton(0, width);
        }
        let (pieces, count) = self.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut out_count = 0usize;
        for &(lower, upper) in pieces.iter().take(count) {
            let result = Self::from_unsigned_span(
                u128::from(lower) << amount,
                u128::from(upper) << amount,
                width,
            )?;
            let (result_pieces, result_count) = result.pieces();
            for piece in result_pieces.iter().take(result_count) {
                list[out_count] = *piece;
                out_count += 1;
            }
        }
        Self::from_pieces(width, list, out_count)
    }

    fn lshr(&self, amount: u64) -> Option<Self> {
        let width = self.width;
        if amount >= u64::from(width) {
            return Self::singleton(0, width);
        }
        let (pieces, count) = self.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut out_count = 0usize;
        for &(lower, upper) in pieces.iter().take(count) {
            list[out_count] = (lower >> amount, upper >> amount);
            out_count += 1;
        }
        Self::from_pieces(width, list, out_count)
    }

    fn ashr(&self, amount: u64) -> Option<Self> {
        let width = self.width;
        if self.is_empty() {
            return Self::empty(width);
        }
        if amount >= u64::from(width) {
            let sign = 1u64 << (width - 1);
            let all_negative = matches!(self.range, ModularRange::Interval { lower, .. } if lower >= sign)
                && self.signed_bounds_i128().is_some_and(|(min, _)| min < 0);
            if all_negative {
                return Self::from_interval(width_last(width), width_last(width), width);
            }
            let all_zero =
                matches!(self.range, ModularRange::Interval { lower: 0, upper } if upper < sign);
            if all_zero {
                return Self::singleton(0, width);
            }
            if matches!(self.range, ModularRange::Empty) {
                return Self::empty(width);
            }
            return Self::full(width);
        }
        let sign_bit = 1u64 << (width - 1);
        let sign_max = sign_bit - 1;
        let modulus = 1i128 << width;
        let (pieces, count) = self.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut out_count = 0usize;
        let push_result = |result: Self, list: &mut [(u64, u64); 8], out: &mut usize| -> bool {
            let (result_pieces, result_count) = result.pieces();
            for piece in result_pieces.iter().take(result_count) {
                if *out >= list.len() {
                    return false;
                }
                list[*out] = *piece;
                *out += 1;
            }
            true
        };
        for &(lower, upper) in pieces.iter().take(count) {
            if let Some(nonneg) = (lower < sign_bit).then(|| (lower, upper.min(sign_max))) {
                let result = Self::from_signed_span(
                    i128::from(nonneg.0 >> amount),
                    i128::from(nonneg.1 >> amount),
                    width,
                )?;
                if !push_result(result, &mut list, &mut out_count) {
                    return Self::full(width);
                }
            }
            if upper >= sign_bit {
                let low = lower.max(sign_bit);
                let signed_low = i128::from(low) - modulus;
                let signed_high = i128::from(upper) - modulus;
                let result =
                    Self::from_signed_span(signed_low >> amount, signed_high >> amount, width)?;
                if !push_result(result, &mut list, &mut out_count) {
                    return Self::full(width);
                }
            }
        }
        Self::from_pieces(width, list, out_count)
    }

    fn extract(&self, lsb: u32, size: u32) -> Option<Self> {
        if size == 0 || size > MAX_RANGE_WIDTH || lsb.checked_add(size)? > self.width {
            return None;
        }
        let modulus = 1u128 << size;
        let (pieces, count) = self.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut out_count = 0usize;
        for &(lower, upper) in pieces.iter().take(count) {
            let q_start = u128::from(lower) >> lsb;
            let q_end = u128::from(upper) >> lsb;
            if q_end - q_start + 1 >= modulus {
                return Self::full(size);
            }
            let start = (q_start % modulus) as u64;
            let end = (q_end % modulus) as u64;
            let result = if q_start / modulus == q_end / modulus {
                Self::from_interval(start, end, size)?
            } else {
                Self::from_wrapped(start, end, size)?
            };
            let (result_pieces, result_count) = result.pieces();
            for piece in result_pieces.iter().take(result_count) {
                if out_count >= list.len() {
                    return Self::full(size);
                }
                list[out_count] = *piece;
                out_count += 1;
            }
        }
        Self::from_pieces(size, list, out_count)
    }

    fn concat(&self, low: &Self) -> Option<Self> {
        let width = self.width.checked_add(low.width)?;
        if width > MAX_RANGE_WIDTH {
            return None;
        }
        let base = 1u128 << low.width;
        let (high_pieces, high_count) = self.pieces();
        let (low_pieces, low_count) = low.pieces();
        let mut list = [(0u64, 0u64); 8];
        let mut count = 0usize;
        for &(high_lower, high_upper) in high_pieces.iter().take(high_count) {
            for &(low_lower, low_upper) in low_pieces.iter().take(low_count) {
                let min = u128::from(high_lower) * base + u128::from(low_lower);
                let max = u128::from(high_upper) * base + u128::from(low_upper);
                let result = Self::from_unsigned_span(min, max, width)?;
                let (result_pieces, result_count) = result.pieces();
                for piece in result_pieces.iter().take(result_count) {
                    if count >= list.len() {
                        return Self::full(width);
                    }
                    list[count] = *piece;
                    count += 1;
                }
            }
        }
        Self::from_pieces(width, list, count)
    }
}

fn interval_has_bit(lower: u64, upper: u64, bit: u32, value: bool) -> bool {
    let start = u128::from(lower);
    let end = u128::from(upper);
    let length = end - start + 1;
    let step = 1u128 << bit;
    let period = step << 1;
    if length >= period {
        return true;
    }
    let offset = if value { step } else { 0 };
    let mut block = start / period;
    let last_block = end / period;
    loop {
        let segment_start = block * period + offset;
        let segment_end = segment_start + step - 1;
        if segment_start <= end && segment_end >= start {
            return true;
        }
        if block == last_block {
            return false;
        }
        block += 1;
    }
}

fn child_range(dag: &ExprDag, id: DagNodeId) -> Option<RangeValue> {
    dag.range(id)
}

fn bv_width(dag: &ExprDag, id: DagNodeId) -> Option<u32> {
    match dag.node(id).sort {
        Sort::BitVector(width) if (1..=MAX_RANGE_WIDTH).contains(&width) => Some(width),
        _ => None,
    }
}

fn compare_range(kind: CompareKind, left: &RangeValue, right: &RangeValue) -> RangeValue {
    let width = left.width.max(right.width);
    let (truth, result_width) = match kind {
        CompareKind::Eq => {
            let disjoint = left.disjoint(right).unwrap_or(false)
                || left
                    .zero_extend(width)
                    .zip(right.zero_extend(width))
                    .is_some_and(|(l, r)| l.disjoint(&r) == Some(true));
            if disjoint {
                (Some(false), 1)
            } else if let (Some(l), Some(r)) = (left.singleton_value(), right.singleton_value()) {
                if l == r {
                    (Some(true), 1)
                } else {
                    (Some(false), 1)
                }
            } else {
                (None, 1)
            }
        }
        CompareKind::Neq => {
            let disjoint = left.disjoint(right).unwrap_or(false)
                || left
                    .zero_extend(width)
                    .zip(right.zero_extend(width))
                    .is_some_and(|(l, r)| l.disjoint(&r) == Some(true));
            if disjoint {
                (Some(true), 1)
            } else if let (Some(l), Some(r)) = (left.singleton_value(), right.singleton_value()) {
                if l == r {
                    (Some(false), 1)
                } else {
                    (Some(true), 1)
                }
            } else {
                (None, 1)
            }
        }
        CompareKind::Ult
        | CompareKind::Ule
        | CompareKind::Slt
        | CompareKind::Sle
        | CompareKind::Sgt => {
            let (l, r) = match (left.zero_extend(width), right.zero_extend(width)) {
                (Some(l), Some(r)) => (l, r),
                _ => return RangeValue::full(1).expect("width 1 exists"),
            };
            let bounds = if matches!(kind, CompareKind::Ult | CompareKind::Ule) {
                let (Some(la), Some(ra)) = (l.unsigned_bounds_u64(), r.unsigned_bounds_u64())
                else {
                    return RangeValue::full(1).expect("width 1 exists");
                };
                (
                    (i128::from(la.0), i128::from(la.1)),
                    (i128::from(ra.0), i128::from(ra.1)),
                )
            } else {
                let (Some(la), Some(ra)) = (l.signed_bounds_i128(), r.signed_bounds_i128()) else {
                    return RangeValue::full(1).expect("width 1 exists");
                };
                (la, ra)
            };
            let ((amin, amax), (bmin, bmax)) = bounds;
            let decision = match kind {
                CompareKind::Ult => {
                    if amax < bmin {
                        Some(true)
                    } else if amin >= bmax {
                        Some(false)
                    } else {
                        None
                    }
                }
                CompareKind::Ule => {
                    if amax <= bmin {
                        Some(true)
                    } else if amin > bmax {
                        Some(false)
                    } else {
                        None
                    }
                }
                CompareKind::Slt => {
                    if amax < bmin {
                        Some(true)
                    } else if amin >= bmax {
                        Some(false)
                    } else {
                        None
                    }
                }
                CompareKind::Sle => {
                    if amax <= bmin {
                        Some(true)
                    } else if amin > bmax {
                        Some(false)
                    } else {
                        None
                    }
                }
                CompareKind::Sgt => {
                    if amin > bmax {
                        Some(true)
                    } else if amax <= bmin {
                        Some(false)
                    } else {
                        None
                    }
                }
                _ => unreachable!(),
            };
            (decision, 1)
        }
    };
    match truth {
        Some(flag) => RangeValue::singleton(u64::from(flag), result_width)
            .expect("boolean range width is valid"),
        None => RangeValue::full(result_width).expect("boolean range width is valid"),
    }
}

#[derive(Clone, Copy)]
enum CompareKind {
    Eq,
    Neq,
    Ult,
    Ule,
    Slt,
    Sle,
    Sgt,
}

/// Transfer one DAG operator from child cached ranges and (optionally) its
/// known-bits value for the KnownBits -> Range fallback.
pub(crate) fn analyze_op(
    dag: &ExprDag,
    op: &DagOp,
    known_result: Option<&KnownBits>,
) -> Option<RangeValue> {
    match op {
        DagOp::Const { val, size } => RangeValue::singleton(*val, *size),
        DagOp::Var { sort, .. } => match sort {
            Sort::BitVector(width) => RangeValue::full(*width),
            _ => None,
        },
        DagOp::Add(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            a.add(&b)
        }
        DagOp::Sub(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            a.sub(&b)
        }
        DagOp::Mul(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            a.mul(&b)
        }
        DagOp::And(a, b) | DagOp::Or(a, b) | DagOp::Xor(a, b) => {
            if let Some(known) = known_result {
                if let Some(range) = RangeValue::from_known_bits(known) {
                    return Some(range);
                }
            }
            let width = bv_width(dag, *a)?.max(bv_width(dag, *b)?);
            RangeValue::full(width)
        }
        DagOp::Udiv(a, b) | DagOp::Urem(a, b) => {
            if let Some(known) = known_result {
                if let Some(range) = RangeValue::from_known_bits(known) {
                    return Some(range);
                }
            }
            let width = bv_width(dag, *a)?.max(bv_width(dag, *b)?);
            RangeValue::full(width)
        }
        DagOp::Sdiv(a, _) | DagOp::Srem(a, _) | DagOp::Smod(a, _) => {
            if let Some(known) = known_result {
                if let Some(range) = RangeValue::from_known_bits(known) {
                    return Some(range);
                }
            }
            let width = bv_width(dag, *a)?;
            RangeValue::full(width)
        }
        DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
            let (source, amount) = (child_range(dag, *a)?, child_range(dag, *b)?);
            if source.width != bv_width(dag, *a)? || amount.width != bv_width(dag, *b)? {
                return None;
            }
            if source.width != amount.width {
                return None;
            }
            let Some(amount_value) = amount.singleton_value() else {
                if source.singleton_value() == Some(0) {
                    return RangeValue::singleton(0, source.width);
                }
                return RangeValue::full(source.width);
            };
            match op {
                DagOp::Shl(..) => source.shl(amount_value),
                DagOp::Lshr(..) => source.lshr(amount_value),
                DagOp::Ashr(..) => source.ashr(amount_value),
                _ => unreachable!(),
            }
        }
        DagOp::Extract { expr, lsb, size } => {
            let source = child_range(dag, *expr)?;
            source.extract(*lsb, *size)
        }
        DagOp::Concat(a, b) => {
            let (high, low) = (child_range(dag, *a)?, child_range(dag, *b)?);
            high.concat(&low)
        }
        DagOp::Ite { cond, t, f } => {
            let cond = child_range(dag, *cond)?;
            if cond.width != 1 {
                return None;
            }
            let t_width = bv_width(dag, *t)?;
            let f_width = bv_width(dag, *f)?;
            let result_width = t_width.max(f_width);
            if let Some(bit) = cond.singleton_value() {
                let chosen = if bit & 1 == 1 {
                    child_range(dag, *t)?
                } else {
                    child_range(dag, *f)?
                };
                return chosen.zero_extend(result_width);
            }
            let (Some(t), Some(f)) = (child_range(dag, *t), child_range(dag, *f)) else {
                return RangeValue::full(result_width);
            };
            let t = t.zero_extend(result_width)?;
            let f = f.zero_extend(result_width)?;
            t.union(&f).or_else(|| RangeValue::full(result_width))
        }
        DagOp::Eq(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            Some(compare_range(CompareKind::Eq, &a, &b))
        }
        DagOp::Neq(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            Some(compare_range(CompareKind::Neq, &a, &b))
        }
        DagOp::Ult(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            Some(compare_range(CompareKind::Ult, &a, &b))
        }
        DagOp::Ule(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            Some(compare_range(CompareKind::Ule, &a, &b))
        }
        DagOp::Slt(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            if a.width != b.width {
                return None;
            }
            Some(compare_range(CompareKind::Slt, &a, &b))
        }
        DagOp::Sle(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            if a.width != b.width {
                return None;
            }
            Some(compare_range(CompareKind::Sle, &a, &b))
        }
        DagOp::Sgt(a, b) => {
            let (a, b) = (child_range(dag, *a)?, child_range(dag, *b)?);
            if a.width != b.width {
                return None;
            }
            Some(compare_range(CompareKind::Sgt, &a, &b))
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

/// One bounded reduced-product refinement pass in both directions: fold
/// range-derived known bits into known bits, then narrow the range with the
/// refined known-bits bounds. No fixpoint loop is attempted.
pub(crate) fn refine_pair(
    known: Option<KnownBits>,
    range: Option<RangeValue>,
) -> (Option<KnownBits>, Option<RangeValue>) {
    if REDUCED_PRODUCT_ROUNDS == 0 {
        return (known, range);
    }
    let refined_known = match (known, range.as_ref()) {
        (Some(known), Some(range)) => range
            .to_known_bits()
            .and_then(|from_range| known.refine_with(&from_range))
            .or(Some(known)),
        (known, _) => known,
    };
    let refined_range = match (refined_known.as_ref(), range) {
        (Some(known), Some(range)) if known.width() == range.width() => {
            match RangeValue::from_known_bits(known) {
                Some(known_range) => match range.intersect(&known_range) {
                    Some(intersection) if !intersection.is_empty() => Some(intersection),
                    _ => Some(range),
                },
                None => Some(range),
            }
        }
        (_, range) => range,
    };
    (refined_known, refined_range)
}

/// Analyze a standalone expression by lowering it into a fresh persistent DAG
/// and reading its cached context-independent range.
#[must_use]
pub fn analyze_range(expr: &SymExpr) -> Option<RangeValue> {
    let mut aig = crate::aig::AigManager::new();
    let root = aig.intern_simplified_root(expr).ok()?;
    aig.dag_range(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructors_validate_and_normalize_ranges() {
        assert!(RangeValue::empty(0).is_none());
        assert!(RangeValue::full(65).is_none());
        assert!(RangeValue::from_interval(5, 4, 8).is_none());
        assert!(RangeValue::from_interval(0, 256, 8).is_none());
        assert!(RangeValue::from_wrapped(4, 5, 8).is_none());
        assert_eq!(
            RangeValue::from_interval(0, 255, 8).unwrap().range(),
            ModularRange::Full
        );
        assert_eq!(
            RangeValue::from_wrapped(5, 4, 8).unwrap().range(),
            ModularRange::Full
        );
        let wrapped = RangeValue::from_wrapped(250, 4, 8).unwrap();
        assert!(
            wrapped.contains(250)
                && wrapped.contains(255)
                && wrapped.contains(0)
                && wrapped.contains(4)
        );
        assert!(!wrapped.contains(5) && !wrapped.contains(249));
        assert_eq!(
            RangeValue::singleton(0x1ff, 8).unwrap().singleton_value(),
            Some(0xff)
        );
    }

    #[test]
    fn modular_arithmetic_examples_and_union_are_exact() {
        let a = RangeValue::from_interval(250, 255, 8).unwrap();
        let b = RangeValue::singleton(5, 8).unwrap();
        let sum = a.add(&b).unwrap();
        assert_eq!(
            sum.range(),
            ModularRange::Wrapped {
                lower: 255,
                upper: 4
            }
        );
        assert!(sum.contains(255));
        for value in 0..=4 {
            assert!(sum.contains(value));
        }
        assert!(!sum.contains(5));

        let low = RangeValue::from_interval(0, 5, 8).unwrap();
        let adjacent = RangeValue::from_interval(6, 15, 8).unwrap();
        assert_eq!(
            low.union(&adjacent).unwrap().range(),
            ModularRange::Interval {
                lower: 0,
                upper: 15
            }
        );
        let gapped = RangeValue::from_interval(10, 15, 8).unwrap();
        assert_eq!(
            low.union(&gapped).unwrap().range(),
            ModularRange::Interval {
                lower: 0,
                upper: 15
            }
        );
        let left = RangeValue::from_interval(10, 20, 8).unwrap();
        let right = RangeValue::from_interval(30, 40, 8).unwrap();
        assert_eq!(
            left.union(&right).unwrap().range(),
            ModularRange::Interval {
                lower: 10,
                upper: 40
            }
        );
        let wrapped_a = RangeValue::from_interval(250, 255, 8).unwrap();
        let wrapped_b = RangeValue::from_interval(0, 4, 8).unwrap();
        assert_eq!(
            wrapped_a.union(&wrapped_b).unwrap().range(),
            ModularRange::Wrapped {
                lower: 250,
                upper: 4
            }
        );
        assert_eq!(low.disjoint(&gapped), Some(true));
        assert_eq!(low.disjoint(&wrapped_b), Some(false));

        let product = a.mul(&RangeValue::singleton(2, 8).unwrap()).unwrap();
        assert_eq!(
            product.range(),
            ModularRange::Interval {
                lower: 244,
                upper: 254
            }
        );
        let shifted = a.shl(5).unwrap();
        assert_eq!(
            shifted.range(),
            ModularRange::Interval {
                lower: 64,
                upper: 224
            }
        );
        assert_eq!(a.lshr(4).unwrap().singleton_value(), Some(15));
        let arithmetic = RangeValue::from_interval(128, 255, 8).unwrap();
        assert_eq!(
            arithmetic.ashr(1).unwrap().range(),
            ModularRange::Interval {
                lower: 192,
                upper: 255
            }
        );
    }

    #[test]
    fn range_and_known_bits_cross_conversion_is_sound() {
        let range = RangeValue::from_interval(0, 15, 8).unwrap();
        let known = range.to_known_bits().unwrap();
        assert_eq!(known.known_zero().low_u64(), 0xf0);
        assert_eq!(known.known_one().low_u64(), 0);
        assert_eq!(
            RangeValue::from_known_bits(&known).unwrap().range(),
            ModularRange::Interval {
                lower: 0,
                upper: 15
            }
        );

        let signed_low = RangeValue::from_interval(250, 255, 8).unwrap();
        let known = signed_low.to_known_bits().unwrap();
        assert_eq!(known.known_one().low_u64(), 0xf8);
        assert_eq!(known.known_zero().low_u64(), 0);
        assert_eq!(signed_low.signed_bounds_i128(), Some((-6, -1)));
    }

    #[test]
    fn bounds_enclose_every_concrete_member() {
        for width in 1..=4u32 {
            let last = width_last(width);
            let sign_bit = 1u64 << (width - 1);
            let modulus = 1i128 << width;
            for lower in 0..=last {
                for upper in lower..=last {
                    let range = RangeValue::from_interval(lower, upper, width).unwrap();
                    let (ulo, uhi) = range.unsigned_bounds_u64().unwrap();
                    let (slo, shi) = range.signed_bounds_i128().unwrap();
                    for value in lower..=upper {
                        assert!(ulo <= value && value <= uhi);
                        let signed_value = if value < sign_bit {
                            i128::from(value)
                        } else {
                            i128::from(value) - modulus
                        };
                        assert!(
                            slo <= signed_value && signed_value <= shi,
                            "{slo} {signed_value} {shi} {range:?}"
                        );
                    }
                }
                for upper in 0..lower {
                    let range = RangeValue::from_wrapped(lower, upper, width).unwrap();
                    let (ulo, uhi) = range.unsigned_bounds_u64().unwrap();
                    let (slo, shi) = range.signed_bounds_i128().unwrap();
                    for value in (0..=upper).chain(lower..=last) {
                        assert!(ulo <= value && value <= uhi);
                        let signed_value = if value < sign_bit {
                            i128::from(value)
                        } else {
                            i128::from(value) - modulus
                        };
                        assert!(
                            slo <= signed_value && signed_value <= shi,
                            "{slo} {signed_value} {shi} {range:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn exhaustive_abstract_operand_pairs_add_sub_mul_are_sound() {
        for width in 1..=4u32 {
            let last = width_last(width);
            let modulus_i128 = 1i128 << width;
            let mask = last;
            let mut states = vec![RangeValue::full(width).unwrap()];
            for lower in 0..=last {
                for upper in lower..=last {
                    let range = RangeValue::from_interval(lower, upper, width).unwrap();
                    if !states.contains(&range) {
                        states.push(range);
                    }
                }
            }
            for lower in 1..=last {
                for upper in 0..lower {
                    let range = RangeValue::from_wrapped(lower, upper, width).unwrap();
                    if !states.contains(&range) {
                        states.push(range);
                    }
                }
            }
            let members = |range: &RangeValue| -> Vec<u64> {
                (0..=last).filter(|&value| range.contains(value)).collect()
            };
            for a in &states {
                let av = members(a);
                for b in &states {
                    let bv = members(b);
                    let add = a.add(b).unwrap();
                    let sub = a.sub(b).unwrap();
                    let mul = a.mul(b).unwrap();
                    for amount in 0..=u64::from(width) + 1 {
                        let shl = a.shl(amount).unwrap();
                        let lshr = a.lshr(amount).unwrap();
                        let ashr = a.ashr(amount).unwrap();
                        for &x in &av {
                            let signed_x = if x < (1u64 << (width - 1)) {
                                i128::from(x)
                            } else {
                                i128::from(x) - modulus_i128
                            };
                            let expected_shl = if amount >= u64::from(width) {
                                0
                            } else {
                                (x << amount) & mask
                            };
                            let expected_lshr = if amount >= u64::from(width) {
                                0
                            } else {
                                x >> amount
                            };
                            let expected_ashr = if amount >= u64::from(width) {
                                if signed_x < 0 {
                                    mask
                                } else {
                                    0
                                }
                            } else {
                                ((signed_x >> amount) as u64) & mask
                            };
                            assert!(shl.contains(expected_shl));
                            assert!(lshr.contains(expected_lshr));
                            assert!(ashr.contains(expected_ashr));
                        }
                    }
                    for &x in &av {
                        for &y in &bv {
                            assert!(add.contains((x + y) & mask), "{a:?}+{b:?} lost {x}+{y}");
                            assert!(
                                sub.contains(x.wrapping_sub(y) & mask),
                                "{a:?}-{b:?} lost {x}-{y}"
                            );
                            assert!(
                                mul.contains(x.wrapping_mul(y) & mask),
                                "{a:?}*{b:?} lost {x}*{y}"
                            );
                        }
                    }
                }
            }
        }
    }

    fn check_reduction(known: KnownBits, range: RangeValue) {
        let (bits, narrowed) = refine_pair(Some(known), Some(range));
        let (bits, narrowed) = (bits.unwrap(), narrowed.unwrap());
        let allows = |k: KnownBits, x: u64| {
            x & k.known_zero().low_u64() == 0 && !x & k.known_one().low_u64() == 0
        };
        for x in 0..=width_last(range.width()) {
            assert!(!narrowed.contains(x) || range.contains(x));
            assert!(!allows(bits, x) || allows(known, x));
            assert_eq!(
                range.contains(x) && allows(known, x),
                narrowed.contains(x) && allows(bits, x),
                "range={range:?} known={known:?} x={x}"
            );
        }
    }

    fn check_all_ranges(known: KnownBits, width: u32) {
        let last = width_last(width);
        check_reduction(known, RangeValue::empty(width).unwrap());
        for lo in 0..=last {
            for hi in 0..=last {
                let range = RangeValue::from_interval(lo, hi, width)
                    .or_else(|| RangeValue::from_wrapped(lo, hi, width))
                    .unwrap();
                check_reduction(known, range);
            }
        }
    }

    #[test]
    fn exhaustive_reduction_preserves_joint_membership() {
        for width in 1..=4 {
            let last = width_last(width);
            let masks = (0..=last).flat_map(|z| (0..=last).map(move |o| (z, o)));
            for (z, o) in masks.filter(|(z, o)| z & o == 0) {
                let known =
                    KnownBits::from_masks(width, BitMask::from_u64(z), BitMask::from_u64(o));
                check_all_ranges(known.unwrap(), width);
            }
        }
    }

    #[test]
    fn intersection_never_widens_the_existing_range() {
        let existing = RangeValue::from_wrapped(10, 5, 4).unwrap();
        let known_range = RangeValue::from_interval(3, 12, 4).unwrap();
        assert!(existing.intersect(&known_range).is_none());
        let (_, refined) = refine_pair(Some(known_range.to_known_bits().unwrap()), Some(existing));
        let refined = refined.unwrap();
        assert_eq!(refined.range(), existing.range());
        assert!(!refined.contains(6) && !refined.contains(9));

        // A genuinely bit-constrained KnownBits value maps to [3, 11]. The
        // exact intersection with Wrapped(10,5) is [3,5] union [10,11]; its
        // circular hull [3,11] would re-introduce the excluded gap [6,9], so
        // refinement must keep the existing wrapped range instead.
        let mut known_zero = BitMask::ZERO;
        known_zero.set(2, true);
        let mut known_one = BitMask::ZERO;
        known_one.set(0, true);
        known_one.set(1, true);
        let known = KnownBits::from_masks(4, known_zero, known_one).unwrap();
        let constrained_range = RangeValue::from_known_bits(&known).unwrap();
        assert_eq!(
            constrained_range.range(),
            ModularRange::Interval {
                lower: 3,
                upper: 11
            }
        );
        assert!(existing.intersect(&constrained_range).is_none());
        let (refined_known, refined_range) = refine_pair(Some(known), Some(existing));
        assert_eq!(refined_known.unwrap(), known);
        let refined_range = refined_range.unwrap();
        assert_eq!(refined_range.range(), existing.range());
        assert!(!refined_range.contains(6) && !refined_range.contains(9));

        let interval = RangeValue::from_interval(2, 8, 4).unwrap();
        let other = RangeValue::from_interval(6, 12, 4).unwrap();
        let intersection = interval.intersect(&other).unwrap();
        assert_eq!(
            intersection.range(),
            ModularRange::Interval { lower: 6, upper: 8 }
        );
        assert_eq!(intersection.is_subset_of(&interval), Some(true));
        assert_eq!(intersection.is_subset_of(&other), Some(true));
    }

    #[test]
    fn wrapped_zero_extension_uses_the_low_interval_hull() {
        let wrapped = RangeValue::from_wrapped(14, 1, 4).unwrap();
        let extended = wrapped.zero_extend(8).unwrap();
        assert_eq!(extended.width(), 8);
        assert_eq!(
            extended.range(),
            ModularRange::Interval {
                lower: 0,
                upper: 15
            }
        );
        for value in [0, 1, 14, 15] {
            assert!(extended.contains(value));
        }
        assert!(!extended.contains(16));
        assert!(!extended.contains(255));
    }

    #[test]
    fn reduced_product_refines_range_from_known_bits() {
        let full = RangeValue::full(8).unwrap();
        let known = RangeValue::from_interval(0, 15, 8)
            .unwrap()
            .to_known_bits()
            .unwrap();
        let (_, range) = refine_pair(Some(known), Some(full));
        assert_eq!(
            range.unwrap().range(),
            ModularRange::Interval {
                lower: 0,
                upper: 15
            }
        );
    }

    #[test]
    fn extraction_and_concatenation_keep_width_and_sound_containment() {
        let wide = RangeValue::from_interval(250, 255, 8).unwrap();
        let extracted = wide.extract(4, 4).unwrap();
        assert_eq!(extracted.width(), 4);
        assert_eq!(extracted.singleton_value(), Some(15));

        let high = RangeValue::from_interval(0, 15, 8).unwrap();
        let low = RangeValue::from_interval(0, 15, 8).unwrap();
        let joined = high.concat(&low).unwrap();
        assert_eq!(joined.width(), 16);
        assert!(joined.contains(0x0f0f) && joined.contains(0));
    }
}
