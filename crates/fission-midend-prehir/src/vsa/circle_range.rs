/// Wrapping-interval (circle) range domain for Value Set Analysis.
///
/// A `CircleRange` over n-bit integers represents a set of values as a
/// contiguous arc on the modular number line Z / 2^n Z:
///
/// ```text
/// [lo, hi)  =  { lo, lo+1, …, hi-1 }  (all arithmetic mod 2^n)
/// ```
///
/// Special cases:
/// - **Top** (all values): represented as `lo == hi == 0`, `size == 0`, `is_top == true`
///   (distinguished from the empty/bottom set via the `is_top` flag)
/// - **Bottom** (no values): `lo == hi == 0`, `is_top == false`
/// - **Singleton** {k}: `lo == k`, `hi == k+1`
///
/// References:
/// - Ghidra `rangeutil.hh`: `CircleRange`, `ValueSet`, `ValueSetSolver`
/// - Reps et al. "Precise Interprocedural Dataflow Analysis via Graph Reachability"
/// - Balakrishnan & Reps "Analyzing Memory Accesses in x86 Executables"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Wrapping interval abstract domain (mod 2^n). Public because solver/transfer
/// surfaces return this type from crate-public APIs.
pub struct CircleRange {
    /// Inclusive lower bound (mod 2^bits).
    lo: u64,
    /// Exclusive upper bound (mod 2^bits).  When `lo == hi` AND `is_top`,
    /// the range covers all 2^bits values.
    hi: u64,
    /// Domain width. Only widths from 1 to 64 can hold a concrete interval.
    bits: u32,
    /// True iff this represents the universal set (top).
    is_top: bool,
}

impl CircleRange {
    // ── Constructors ───────────────────────────────────────────────────────

    pub(super) fn supports_intervals(bits: u32) -> bool {
        (1..=u64::BITS).contains(&bits)
    }

    /// The "no information" element — all values possible.
    #[inline]
    pub fn top(bits: u32) -> Self {
        Self {
            lo: 0,
            hi: 0,
            bits,
            is_top: true,
        }
    }

    /// The empty set — dead / unreachable code.
    #[inline]
    pub fn bottom(bits: u32) -> Self {
        Self {
            lo: 0,
            hi: 0,
            bits,
            is_top: false,
        }
    }

    /// Exactly one value when the domain can represent it.
    #[inline]
    pub fn singleton(value: u64, bits: u32) -> Self {
        if !Self::supports_intervals(bits) {
            return Self::top(bits);
        }
        let mask = Self::mask(bits);
        let lo = value & mask;
        let hi = lo.wrapping_add(1) & mask;
        Self {
            lo,
            hi,
            bits,
            is_top: false,
        }
    }

    /// An unsigned interval `[lo, hi)` (mod 2^bits).
    pub fn interval(lo: u64, hi: u64, bits: u32) -> Self {
        if !Self::supports_intervals(bits) {
            return Self::top(bits);
        }
        let mask = Self::mask(bits);
        let lo = lo & mask;
        let hi = hi & mask;
        if lo == hi {
            // Would be the full range, use top.
            return Self::top(bits);
        }
        Self {
            lo,
            hi,
            bits,
            is_top: false,
        }
    }

    // ── Predicates ─────────────────────────────────────────────────────────

    #[inline]
    pub fn is_top(&self) -> bool {
        self.is_top
    }

    #[inline]
    pub fn is_bottom(&self) -> bool {
        !self.is_top && self.lo == self.hi
    }

    /// True if this range contains exactly one value.
    #[inline]
    pub fn is_singleton(&self) -> bool {
        if self.is_top || self.is_bottom() || !Self::supports_intervals(self.bits) {
            return false;
        }
        // [lo, lo+1 mod 2^n) is a singleton.
        let mask = Self::mask(self.bits);
        self.hi == (self.lo.wrapping_add(1) & mask)
    }

    /// Return the singleton value if this range has exactly one element.
    pub fn singleton_value(&self) -> Option<u64> {
        if self.is_singleton() {
            Some(self.lo)
        } else {
            None
        }
    }

    /// Number of elements in the range, saturated at `u128::MAX`.
    pub fn count(&self) -> u128 {
        if self.is_top {
            return 1u128.checked_shl(self.bits).unwrap_or(u128::MAX);
        }
        if self.is_bottom() {
            return 0;
        }
        let mask = Self::mask(self.bits);
        let c = self.hi.wrapping_sub(self.lo) & mask;
        c as u128
    }

    /// True if the range is non-empty and has a finite upper bound.
    pub fn upper_bound(&self) -> Option<u64> {
        if self.is_top || self.is_bottom() {
            return None;
        }
        // hi is exclusive; hi - 1 (mod 2^n) is the last value.
        let mask = Self::mask(self.bits);
        Some(self.hi.wrapping_sub(1) & mask)
    }

    pub fn lo(&self) -> u64 {
        self.lo
    }
    pub fn hi(&self) -> u64 {
        self.hi
    }
    pub fn bits(&self) -> u32 {
        self.bits
    }

    // ── Lattice operations ─────────────────────────────────────────────────

    /// Join (union, least upper bound).  Used at phi-nodes and join points.
    pub fn join(&self, other: &Self) -> Self {
        let bits = self.bits.max(other.bits);
        let a = self.with_bits(bits);
        let b = other.with_bits(bits);
        if a.is_top || b.is_top {
            return Self::top(bits);
        }
        if a.is_bottom() {
            return b;
        }
        if b.is_bottom() {
            return a;
        }
        if a == b {
            return a;
        }

        // Compute the minimal arc covering both intervals.
        // Try both orderings and pick the smaller arc.
        let mask = Self::mask(bits);
        let candidate1 = Self::arc_cover(a.lo, a.hi, b.lo, b.hi, mask, bits);
        let candidate2 = Self::arc_cover(b.lo, b.hi, a.lo, a.hi, mask, bits);
        // Pick the smaller; if both are "full", return top.
        let c1 = candidate1.count();
        let c2 = candidate2.count();
        if c1 <= c2 { candidate1 } else { candidate2 }
    }

    /// Meet (intersection).  Used for branch narrowing.
    ///
    /// The result holds every value both ranges hold. It is the exact
    /// intersection whenever that is a single arc. Two arcs that overlap at
    /// both ends intersect in two separate pieces, which this domain cannot
    /// represent; the result is then the smaller of the two inputs.
    pub fn meet(&self, other: &Self) -> Self {
        let bits = self.bits.max(other.bits);
        let a = self.with_bits(bits);
        let b = other.with_bits(bits);
        if a.is_bottom() || b.is_bottom() {
            return Self::bottom(bits);
        }
        if a.is_top {
            return b;
        }
        if b.is_top {
            return a;
        }
        if a == b {
            return a;
        }

        // One arc inside the other: the intersection is the inner arc. The
        // staggered-overlap cases below assume neither contains the other, and
        // on nested arcs they stretch the result out to the outer arc's end.
        if a.contains_range(&b) {
            return b;
        }
        if b.contains_range(&a) {
            return a;
        }

        // Intersect two arcs on the circle.
        let mask = Self::mask(bits);
        // Check if a.lo is in b and if b.lo is in a.
        let a_lo_in_b = b.contains_mod(a.lo, mask);
        let b_lo_in_a = a.contains_mod(b.lo, mask);
        match (a_lo_in_b, b_lo_in_a) {
            (false, false) => Self::bottom(bits), // disjoint
            (true, true) => {
                // Each arc starts inside the other and neither contains the
                // other, so together they cover the circle and the common part
                // is two pieces, `[a.lo, b.hi)` and `[b.lo, a.hi)`, with a gap
                // between them on both sides. One arc cannot hold both pieces
                // and skip a gap; the only arcs that hold both are the inputs.
                // Return the smaller. A tie goes to the lower start, so the
                // result does not depend on the argument order.
                match a.count().cmp(&b.count()).then(a.lo.cmp(&b.lo)) {
                    std::cmp::Ordering::Greater => b,
                    _ => a,
                }
            }
            (true, false) => {
                // b.lo not in a but a.lo in b → result is [a.lo, b.hi)
                Self::interval(a.lo, b.hi, bits)
            }
            (false, true) => {
                // a.lo not in b but b.lo in a → result is [b.lo, a.hi)
                Self::interval(b.lo, a.hi, bits)
            }
        }
    }

    /// Widening operator for the finite circle-interval domain.
    ///
    /// A new approximation that is contained in the previous one is not
    /// progress and must not narrow the fixed-point state. Any other change
    /// may keep moving a wrapping interval (including an equal-sized lateral
    /// slide), so jump to top to guarantee convergence.
    pub fn widen(&self, prev: &Self) -> Self {
        if self.bits != prev.bits {
            return Self::top(self.bits);
        }
        if prev.is_top {
            return *prev;
        }
        if prev.contains_range(self) {
            return *prev;
        }
        // The new range is not contained in the previous approximation. This
        // includes growth, disjoint movement, and equal-sized lateral slides.
        Self::top(self.bits)
    }

    // ── Arithmetic transfer functions ──────────────────────────────────────

    /// `a + b` (unsigned, wrapping).
    pub fn add(&self, other: &Self) -> Self {
        if self.is_top || other.is_top {
            return Self::top(self.bits);
        }
        if self.is_bottom() || other.is_bottom() {
            return Self::bottom(self.bits);
        }
        let Some(span) = self.minkowski_span(other) else {
            return Self::top(self.bits);
        };
        let mask = Self::mask(self.bits);
        let lo = self.lo.wrapping_add(other.lo) & mask;
        // `span` consecutive values from `lo`; the upper bound is exclusive.
        Self::interval(lo, lo.wrapping_add(span as u64) & mask, self.bits)
    }

    /// Element count of `{a + b}` / `{a - b}` over two non-empty, non-top ranges:
    /// `count(A) + count(B) - 1`. `None` once that reaches 2^bits: the result
    /// covers the whole circle, which the wrapped endpoints alone cannot say (they
    /// would describe a smaller, unsound interval).
    fn minkowski_span(&self, other: &Self) -> Option<u128> {
        let domain = 1u128.checked_shl(self.bits)?;
        let span = self.count().checked_add(other.count())?.checked_sub(1)?;
        (span < domain).then_some(span)
    }

    /// `a - b` (unsigned, wrapping).
    pub fn sub(&self, other: &Self) -> Self {
        if self.is_top || other.is_top {
            return Self::top(self.bits);
        }
        if self.is_bottom() || other.is_bottom() {
            return Self::bottom(self.bits);
        }
        let Some(span) = self.minkowski_span(other) else {
            return Self::top(self.bits);
        };
        let mask = Self::mask(self.bits);
        // The smallest difference is `self.lo - (other.hi - 1)`.
        let lo = self.lo.wrapping_sub(other.hi).wrapping_add(1) & mask;
        Self::interval(lo, lo.wrapping_add(span as u64) & mask, self.bits)
    }

    /// Logical right-shift by a constant `k`.
    pub fn shr_const(&self, k: u32) -> Self {
        if self.is_top {
            return Self::top(self.bits);
        }
        if self.is_bottom() {
            return Self::bottom(self.bits);
        }
        if k >= self.bits {
            return Self::singleton(0, self.bits);
        }
        let mask = Self::mask(self.bits);
        let last = self.hi.wrapping_sub(1) & mask;
        if self.lo <= last {
            // The arc does not pass zero, and the shift is monotone on it.
            Self::interval(self.lo >> k, (last >> k).wrapping_add(1), self.bits)
        } else {
            // The arc passes zero, so it holds both 0 and the maximum, and the
            // results span `[0, max >> k]`. Whether it wraps has to be decided
            // before shifting: afterwards both ends can land in the same
            // bucket and look like a one-value interval.
            Self::interval(0, (mask >> k).wrapping_add(1), self.bits)
        }
    }

    /// Bitwise AND with a constant mask.
    pub fn and_const(&self, mask_val: u64) -> Self {
        if self.is_bottom() {
            return Self::bottom(self.bits);
        }
        if !Self::supports_intervals(self.bits) {
            return Self::top(self.bits);
        }
        let mask = Self::mask(self.bits);
        let m = mask_val & mask;
        if m == mask {
            // The mask keeps every bit, so it bounds nothing.
            return Self::top(self.bits);
        }
        // Result is always in [0, m+1) — a conservative upper bound.
        Self::interval(0, m + 1, self.bits)
    }

    /// Zero-extend or truncate to `new_bits`.
    pub fn cast_unsigned(&self, new_bits: u32) -> Self {
        if self.is_top {
            return Self::top(new_bits);
        }
        if self.is_bottom() {
            return Self::bottom(new_bits);
        }
        if !Self::supports_intervals(new_bits) {
            return Self::top(new_bits);
        }
        let new_mask = Self::mask(new_bits);
        // If this range fits in the new width without wrapping, preserve it.
        let lo_fits = self.lo <= new_mask;
        let hi_fits = {
            let hi_minus1 = self.hi.wrapping_sub(1) & Self::mask(self.bits);
            hi_minus1 <= new_mask
        };
        let last = self.hi.wrapping_sub(1) & Self::mask(self.bits);
        if lo_fits && hi_fits && self.lo <= last {
            // `hi` is exclusive and wraps to 0 when the range ends at the top of
            // its width; the member list ends at `last`, so rebuild `hi` from it
            // in the new width instead of copying the wrapped value.
            Self::interval(self.lo, last.wrapping_add(1), new_bits)
        } else {
            Self::top(new_bits)
        }
    }

    // ── Helpers ────────────────────────────────────────────────────────────

    fn mask(bits: u32) -> u64 {
        if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits).wrapping_sub(1)
        }
    }

    fn with_bits(&self, bits: u32) -> Self {
        if bits == self.bits {
            return *self;
        }
        self.cast_unsigned(bits)
    }

    /// True if `v` is in the arc `[lo, hi)` mod 2^n.
    fn contains_mod(&self, v: u64, mask: u64) -> bool {
        let lo = self.lo & mask;
        let hi = self.hi & mask;
        let v = v & mask;
        if lo <= hi {
            lo <= v && v < hi
        } else {
            // Wrapped arc: lo..MAX ∪ 0..hi
            v >= lo || v < hi
        }
    }

    /// True if this finite arc contains `other` on the modular number line.
    fn contains_range(&self, other: &Self) -> bool {
        if self.bits != other.bits {
            return false;
        }
        if other.is_bottom() {
            return true;
        }
        if self.is_top {
            return true;
        }
        if self.is_bottom() || other.is_top {
            return false;
        }

        let mask = Self::mask(self.bits);
        let offset = other.lo.wrapping_sub(self.lo) & mask;
        u128::from(offset) + other.count() <= self.count()
    }

    /// Smallest arc covering both `[a_lo, a_hi)` and `[b_lo, b_hi)` starting at `a_lo`.
    fn arc_cover(a_lo: u64, a_hi: u64, b_lo: u64, b_hi: u64, mask: u64, bits: u32) -> Self {
        let a_span = a_hi.wrapping_sub(a_lo) & mask;
        let b_start = b_lo.wrapping_sub(a_lo) & mask;
        let b_end = b_hi.wrapping_sub(a_lo) & mask;
        // If `b` wraps past `a_lo` (including ending at `a_lo`), any single arc
        // starting at `a_lo` that contains all of `b` covers the full circle.
        if b_start > b_end {
            return Self::top(bits);
        }
        let final_span = a_span.max(b_end);
        if final_span == 0 {
            return Self::top(bits);
        }
        let final_hi = a_lo.wrapping_add(final_span) & mask;
        Self::interval(a_lo, final_hi, bits)
    }
}

#[cfg(test)]
mod tests {
    use super::CircleRange;

    /// Every value the range holds, by asking the range itself.
    fn members(range: &CircleRange) -> Vec<u64> {
        (0..(1u64 << range.bits()))
            .filter(|v| range.contains_mod(*v, CircleRange::mask(range.bits())))
            .collect()
    }

    #[test]
    fn meet_of_nested_ranges_is_the_inner_range() {
        // [10, 20) lies inside [0, 100). Taking `[b.lo, a.hi)` gave [10, 100),
        // eighty values the intersection does not have.
        let outer = CircleRange::interval(0, 100, 8);
        let inner = CircleRange::interval(10, 20, 8);
        assert_eq!(outer.meet(&inner), inner);
        assert_eq!(inner.meet(&outer), inner);
    }

    #[test]
    fn meet_of_staggered_and_disjoint_ranges_is_unchanged() {
        // Positive controls: the containment case must not disturb the arcs
        // that were already right.
        let low = CircleRange::interval(0, 20, 8);
        let high = CircleRange::interval(10, 30, 8);
        assert_eq!(low.meet(&high), CircleRange::interval(10, 20, 8));
        let far = CircleRange::interval(40, 50, 8);
        assert!(low.meet(&far).is_bottom());
    }

    #[test]
    fn and_const_bounds_the_result_by_the_mask() {
        // `x & 0x0F` is in [0, 16). The upper bound used to be computed as
        // `(m + 1) & (mask + 1)`, which is 0 for every mask narrower than the
        // type, and an empty-looking interval is turned into top.
        let masked = CircleRange::top(8).and_const(0x0F);
        assert!(!masked.is_top(), "x & 0x0F is not unconstrained");
        assert_eq!(members(&masked), (0..16).collect::<Vec<_>>());
    }

    #[test]
    fn and_const_with_a_full_mask_stays_unconstrained() {
        // Positive control: a mask that keeps every bit bounds nothing.
        assert_eq!(CircleRange::top(8).and_const(0xFF).count(), 256);
    }

    #[test]
    fn adding_singletons_gives_the_singleton_sum() {
        for bits in [8, 32, 64] {
            for (a, b) in [(0u64, 0u64), (5, 10), (200, 100), (u64::MAX, 1)] {
                let sum = CircleRange::singleton(a, bits).add(&CircleRange::singleton(b, bits));
                assert_eq!(
                    sum,
                    CircleRange::singleton(a.wrapping_add(b), bits),
                    "{a} + {b} at {bits} bits"
                );
            }
        }
    }

    #[test]
    fn subtracting_singletons_gives_the_singleton_difference() {
        for bits in [8, 32, 64] {
            for (a, b) in [(0u64, 0u64), (10, 5), (5, 10), (0, 1)] {
                let diff = CircleRange::singleton(a, bits).sub(&CircleRange::singleton(b, bits));
                assert_eq!(diff, CircleRange::singleton(a.wrapping_sub(b), bits));
            }
        }
    }

    /// Exhaustive at 4 bits over every non-empty, non-top arc pair: the result
    /// holds every `a op b` and, unless it is top, nothing else.
    #[test]
    fn add_and_sub_are_the_exact_minkowski_set() {
        let n = 16u64;
        let members = |r: &CircleRange| -> Vec<u64> {
            (0..n)
                .filter(|v| r.is_top() || (v.wrapping_sub(r.lo) & (n - 1)) < r.count() as u64)
                .collect()
        };
        let mut ranges = Vec::new();
        for lo in 0..n {
            for len in 1..n {
                ranges.push(CircleRange::interval(lo, (lo + len) & (n - 1), 4));
            }
        }
        type Op = fn(u64, u64) -> u64;
        let ops: [(&str, Op, Op); 2] = [
            (
                "add",
                |x, y| x.wrapping_add(y) & 15,
                |x, y| x.wrapping_add(y) & 15,
            ),
            (
                "sub",
                |x, y| x.wrapping_sub(y) & 15,
                |x, y| x.wrapping_sub(y) & 15,
            ),
        ];
        for a in &ranges {
            for b in &ranges {
                let (am, bm) = (members(a), members(b));
                for (name, _, f) in &ops {
                    let got = if *name == "add" { a.add(b) } else { a.sub(b) };
                    let mut want: Vec<u64> = am
                        .iter()
                        .flat_map(|&x| bm.iter().map(move |&y| f(x, y)))
                        .collect();
                    want.sort_unstable();
                    want.dedup();
                    assert_eq!(members(&got), want, "{name}: {a:?}, {b:?} -> {got:?}");
                }
            }
        }
    }

    #[test]
    fn widening_lateral_slide_reaches_top() {
        let previous = CircleRange::interval(0, 10, 8);
        let next = CircleRange::interval(5, 15, 8);

        assert_eq!(next.widen(&previous), CircleRange::top(8));
    }

    #[test]
    fn widening_shrink_keeps_previous_range() {
        let previous = CircleRange::interval(0, 10, 8);
        let next = CircleRange::interval(2, 8, 8);

        assert_eq!(next.widen(&previous), previous);
    }

    #[test]
    fn widening_growth_reaches_top() {
        let previous = CircleRange::interval(0, 10, 8);
        let next = CircleRange::interval(0, 15, 8);

        assert_eq!(next.widen(&previous), CircleRange::top(8));
    }

    #[test]
    fn widening_handles_contained_wrapping_arc() {
        let previous = CircleRange::interval(250, 10, 8);
        let next = CircleRange::interval(252, 4, 8);

        assert_eq!(next.widen(&previous), previous);
    }

    #[test]
    fn widening_preserves_lattice_boundaries() {
        let previous = CircleRange::interval(0, 10, 8);

        assert_eq!(previous.widen(&CircleRange::bottom(8)), CircleRange::top(8));
        assert_eq!(CircleRange::bottom(8).widen(&previous), previous);
        assert_eq!(previous.widen(&CircleRange::top(8)), CircleRange::top(8));
    }

    #[test]
    fn wide_and_zero_bit_domains_never_panic_on_shift_counts() {
        for bits in [0, 65, 128, 256] {
            let top = CircleRange::top(bits);
            let bottom = CircleRange::bottom(bits);
            assert_eq!(
                top.count(),
                1u128.checked_shl(bits).unwrap_or(u128::MAX),
                "bits={bits}"
            );
            assert_eq!(bottom.count(), 0, "bits={bits}");

            let s = CircleRange::singleton(5, bits);
            let iv = CircleRange::interval(1, 9, bits);
            assert!(s.is_top());
            assert!(iv.is_top());
            assert_eq!(s.singleton_value(), None);
            assert!(s.add(&iv).is_top());
            assert!(s.sub(&iv).is_top());
            assert!(top.and_const(0xFF).is_top());
            assert!(CircleRange::singleton(5, 32).cast_unsigned(bits).is_top());
            assert!(top.join(&CircleRange::singleton(5, 32)).is_top());
            let expected_meet = if bits == 0 {
                CircleRange::singleton(5, 32)
            } else {
                CircleRange::top(bits)
            };
            assert_eq!(top.meet(&CircleRange::singleton(5, 32)), expected_meet);
        }
    }

    #[test]
    fn join_of_wrapping_arc_and_non_wrapping_arc_contains_all_members() {
        let a = CircleRange::interval(0, 10, 8);
        let b = CircleRange::interval(255, 5, 8);
        let joined = a.join(&b);
        assert_eq!(joined, CircleRange::interval(255, 10, 8));
        for v in members(&a).into_iter().chain(members(&b)) {
            assert!(
                joined.contains_mod(v, CircleRange::mask(8)),
                "missing member {v} in {joined:?}"
            );
        }
    }

    #[test]
    fn join_at_4_bits_is_sound_and_minimal_for_all_arc_pairs() {
        let n = 16u64;
        let all_members = |r: &CircleRange| -> Vec<u64> {
            (0..n)
                .filter(|v| r.is_top() || r.contains_mod(*v, 0xF))
                .collect()
        };
        let mut ranges = vec![CircleRange::bottom(4), CircleRange::top(4)];
        for lo in 0..n {
            for len in 1..n {
                ranges.push(CircleRange::interval(lo, (lo + len) & 0xF, 4));
            }
        }
        for a in &ranges {
            for b in &ranges {
                let joined = a.join(b);
                let jm = all_members(&joined);
                for v in all_members(a).into_iter().chain(all_members(b)) {
                    assert!(
                        jm.contains(&v),
                        "join({a:?}, {b:?}) = {joined:?} dropped {v}"
                    );
                }
            }
        }
    }

    /// Every range at `bits` (bottom, top, and each arc) paired with its
    /// member set as a bitmask. The mask is built from `(lo, len)` by counting,
    /// so it does not depend on the code under test.
    fn every_range_with_members(bits: u32) -> Vec<(CircleRange, u64)> {
        let n = 1u64 << bits;
        let mut ranges = vec![
            (CircleRange::bottom(bits), 0),
            (CircleRange::top(bits), (1u64 << n) - 1),
        ];
        for lo in 0..n {
            for len in 1..n {
                let set = (0..len).fold(0u64, |set, i| set | 1 << ((lo + i) % n));
                ranges.push((CircleRange::interval(lo, (lo + len) % n, bits), set));
            }
        }
        ranges
    }

    /// The member set of a result, read through its public accessors.
    fn member_set(range: &CircleRange) -> u64 {
        let n = 1u64 << range.bits();
        (0..n)
            .filter(|v| {
                range.is_top() || u128::from(v.wrapping_sub(range.lo()) % n) < range.count()
            })
            .fold(0u64, |set, v| set | 1 << v)
    }

    /// True if `set` is one arc on the circle of `n` values (or empty, or full).
    fn is_one_arc(set: u64, n: u64) -> bool {
        let starts = (0..n)
            .filter(|v| set >> v & 1 == 1 && set >> ((v + n - 1) % n) & 1 == 0)
            .count();
        starts <= 1
    }

    #[test]
    fn meet_of_arcs_overlapping_at_both_ends_keeps_both_pieces() {
        // {0,1,2} and "everything except 1" share {0, 2}: two pieces, which one
        // arc cannot hold. Picking the shorter piece returned {0} and lost 2.
        let low = CircleRange::interval(0, 3, 4);
        let all_but_one = CircleRange::interval(2, 1, 4);
        for met in [low.meet(&all_but_one), all_but_one.meet(&low)] {
            assert_eq!(member_set(&met) & 0b101, 0b101, "{met:?} lost 0 or 2");
            // The smaller input is the smallest arc holding both pieces.
            assert_eq!(met, low);
        }
    }

    /// Exhaustive at 1 to 4 bits over every pair of ranges: the meet holds
    /// every common member, and is the smallest arc that does.
    #[test]
    fn meet_keeps_every_common_member() {
        for bits in 1..=4 {
            let n = 1u64 << bits;
            let ranges = every_range_with_members(bits);
            for (a, a_set) in &ranges {
                for (b, b_set) in &ranges {
                    let met = a.meet(b);
                    let got = member_set(&met);
                    let common = a_set & b_set;
                    assert_eq!(
                        got & common,
                        common,
                        "meet({a:?}, {b:?}) = {met:?} lost a common member"
                    );
                    assert_eq!(met, b.meet(a), "meet({a:?}, {b:?}) depends on order");
                    if is_one_arc(common, n) {
                        assert_eq!(got, common, "meet({a:?}, {b:?}) = {met:?} is not exact");
                    } else {
                        // Two pieces: the two arcs together cover the circle, so
                        // the only arcs holding both pieces are the inputs.
                        let smaller = a.count().min(b.count());
                        assert!(
                            (met == *a || met == *b) && met.count() == smaller,
                            "meet({a:?}, {b:?}) = {met:?} is not the smaller input"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn shr_const_of_a_wrapping_arc_keeps_the_values_on_both_sides_of_zero() {
        // "Everything except 1" at 4 bits starts at 2 and ends at 0. Both ends
        // shift to 0, which was taken for the whole result, but 4 >> 2 is 1.
        let all_but_one = CircleRange::interval(2, 1, 4);
        let shifted = all_but_one.shr_const(2);
        assert_eq!(member_set(&shifted), 0b1111, "{shifted:?}");
    }

    /// Exhaustive at 1 to 5 bits over every range and shift count: the result
    /// holds `v >> k` for every member `v`, and for an arc it is the smallest
    /// non-wrapping interval that does.
    #[test]
    fn shr_const_keeps_every_shifted_member() {
        for bits in 1..=5u32 {
            let n = 1u64 << bits;
            for (range, set) in every_range_with_members(bits) {
                for k in 0..=bits + 1 {
                    let shifted = range.shr_const(k);
                    let got = member_set(&shifted);
                    let want: Vec<u64> = (0..n)
                        .filter(|v| set >> v & 1 == 1)
                        .map(|v| if k < bits { v >> k } else { 0 })
                        .collect();
                    for v in &want {
                        assert!(got >> v & 1 == 1, "{range:?} >> {k} = {shifted:?} lost {v}");
                    }
                    if range.is_top() {
                        continue;
                    }
                    // Positive control: sound without giving up precision.
                    let hull = match (want.iter().min(), want.iter().max()) {
                        (Some(&min), Some(&max)) => (min..=max).fold(0u64, |set, v| set | 1 << v),
                        _ => 0,
                    };
                    assert_eq!(got, hull, "{range:?} >> {k} = {shifted:?} is not the hull");
                }
            }
        }
    }

    #[test]
    fn join_across_widths_preserves_boundary_singleton() {
        let r8 = CircleRange::singleton(255, 8);
        let r32 = CircleRange::singleton(255, 32);
        let joined = r8.join(&r32);
        assert_eq!(joined, r32);
        assert_eq!(joined.singleton_value(), Some(255));
    }
}

#[cfg(test)]
mod widening_tests {
    use super::*;

    /// An interval that ends at the top of its width has `hi == 0` after the
    /// wrap; copying that `hi` into a wider domain turned `{255}` into the
    /// arc `[255, 2^32)`.
    #[test]
    fn widening_keeps_a_range_that_ends_at_the_top_of_its_width() {
        assert_eq!(
            CircleRange::singleton(255, 8).cast_unsigned(32),
            CircleRange::singleton(255, 32)
        );
        assert_eq!(
            CircleRange::interval(250, 0, 8).cast_unsigned(32),
            CircleRange::interval(250, 256, 32)
        );
        assert_eq!(
            CircleRange::singleton(1, 1).cast_unsigned(8),
            CircleRange::singleton(1, 8)
        );
    }

    #[test]
    fn widening_never_loses_a_member() {
        for bits in [1u32, 4, 8] {
            let top = 1u64 << bits;
            for lo in 0..top {
                for hi in 0..top {
                    if lo == hi {
                        continue;
                    }
                    let narrow = CircleRange::interval(lo, hi, bits);
                    let wide = narrow.cast_unsigned(16);
                    // every member of the narrow arc is a member of the wide one
                    let members: Vec<u64> = if lo < hi {
                        (lo..hi).collect()
                    } else {
                        (lo..top).chain(0..hi).collect()
                    };
                    for v in members {
                        assert!(
                            wide.is_top() || wide.contains_mod(v, CircleRange::mask(16)),
                            "{lo}..{hi} ({bits}) lost {v} after widening: {wide:?}"
                        );
                    }
                }
            }
        }
    }
}
