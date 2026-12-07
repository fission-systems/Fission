//! Exhaustive small-width checks for the reduced product.
//!
//! The concretization used here is computed by this file from the raw
//! `lo`/`hi`/mask fields, not by `ValueFacts::contains`, and the concrete
//! operations are plain masked integer arithmetic. At width `W` every element
//! of both component domains is enumerated, so "sound for all elements" is a
//! finite statement that is simply evaluated.

use super::*;
use std::collections::BTreeSet;

/// A set of W-bit values, one bit per value (W <= 4).
type Set = u16;

fn range_set(r: &CircleRange) -> Set {
    let n = 1u64 << r.bits();
    if r.is_top() {
        return ((1u32 << n) - 1) as Set;
    }
    let mut set = 0;
    let mut v = r.lo();
    while v != r.hi() {
        set |= 1 << v;
        v = (v + 1) % n;
    }
    set
}

fn known_set(k: &KnownBits) -> Set {
    let n = 1u64 << k.bits();
    (0..n)
        .filter(|v| v & k.zeros() == 0 && !v & k.ones() == 0)
        .fold(0, |set, v| set | (1 << v))
}

fn gamma(f: &ValueFacts) -> Set {
    range_set(f.range()) & known_set(f.known())
}

fn values(set: Set) -> impl Iterator<Item = u64> {
    (0..16u64).filter(move |v| set & (1 << v) != 0)
}

fn all_ranges(bits: u32) -> Vec<CircleRange> {
    let n = 1u64 << bits;
    let mut out = vec![CircleRange::top(bits), CircleRange::bottom(bits)];
    for lo in 0..n {
        for hi in 0..n {
            if lo != hi {
                out.push(CircleRange::interval(lo, hi, bits));
            }
        }
    }
    out
}

fn all_known(bits: u32) -> Vec<KnownBits> {
    let n = 1u64 << bits;
    let mut out = Vec::new();
    for zeros in 0..n {
        for ones in 0..n {
            if zeros & ones == 0 {
                out.push(KnownBits::from_masks(zeros, ones, bits));
            }
        }
    }
    out.push(KnownBits::bottom(bits));
    out
}

/// Every reduced element at `bits`, without duplicates.
fn all_elements(bits: u32) -> Vec<ValueFacts> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for range in all_ranges(bits) {
        for known in all_known(bits) {
            let element = ValueFacts::from_parts(range, known);
            let key = (
                element.range().lo(),
                element.range().hi(),
                element.range().is_top(),
                element.known().zeros(),
                element.known().ones(),
            );
            if seen.insert(key) {
                out.push(element);
            }
        }
    }
    out
}

fn m(bits: u32) -> u64 {
    (1u64 << bits) - 1
}

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

#[test]
fn reduction_is_exact_for_every_pair_of_components() {
    for bits in [3u32, 4] {
        for range in all_ranges(bits) {
            for known in all_known(bits) {
                let both = range_set(&range) & known_set(&known);
                let reduced = ValueFacts::from_parts(range, known);
                assert_eq!(
                    gamma(&reduced),
                    both,
                    "{range:?} with {known:?} reduced to {reduced:?}"
                );
                // Each component alone is at least as tight as before.
                assert_eq!(
                    range_set(reduced.range()) & !range_set(&range),
                    0,
                    "{range:?} {known:?}"
                );
                assert_eq!(
                    known_set(reduced.known()) & !known_set(&known),
                    0,
                    "{range:?} {known:?}"
                );
                assert_eq!(reduced.is_bottom(), both == 0);
                assert_eq!(reduced.reduce(), reduced, "reduction is idempotent");
                for v in 0..1u64 << bits {
                    assert_eq!(reduced.contains(v), both & (1 << v) != 0);
                }
                if both.count_ones() == 1 {
                    assert_eq!(
                        reduced.as_constant(),
                        Some(u64::from(both.trailing_zeros()))
                    );
                }
            }
        }
    }
}

type Binary = (
    &'static str,
    fn(&ValueFacts, &ValueFacts) -> ValueFacts,
    fn(u64, u64, u32) -> u64,
);

fn binary_ops() -> Vec<Binary> {
    vec![
        ("add", |a, b| a.add(b), |x, y, w| (x + y) & m(w)),
        ("sub", |a, b| a.sub(b), |x, y, w| x.wrapping_sub(y) & m(w)),
        ("mul", |a, b| a.mul(b), |x, y, w| (x * y) & m(w)),
        ("and", |a, b| a.and(b), |x, y, _| x & y),
        ("or", |a, b| a.or(b), |x, y, _| x | y),
        ("xor", |a, b| a.xor(b), |x, y, _| x ^ y),
        (
            "shl",
            |a, b| a.shl(b),
            |x, y, w| {
                if y >= u64::from(w) {
                    0
                } else {
                    (x << y) & m(w)
                }
            },
        ),
        (
            "lshr",
            |a, b| a.lshr(b),
            |x, y, w| if y >= u64::from(w) { 0 } else { x >> y },
        ),
        (
            "ashr",
            |a, b| a.ashr(b),
            |x, y, w| (sext(x, w) >> y.min(u64::from(w - 1))) as u64 & m(w),
        ),
        ("eq", |a, b| a.eq(b, a.bits()), |x, y, _| u64::from(x == y)),
        ("ne", |a, b| a.ne(b, a.bits()), |x, y, _| u64::from(x != y)),
        ("ult", |a, b| a.ult(b, a.bits()), |x, y, _| u64::from(x < y)),
        (
            "ule",
            |a, b| a.ule(b, a.bits()),
            |x, y, _| u64::from(x <= y),
        ),
    ]
}

fn check_binary(bits: u32, a: &ValueFacts, b: &ValueFacts, ops: &[Binary]) {
    let (ga, gb) = (gamma(a), gamma(b));
    for (name, abstract_op, concrete_op) in ops {
        let result = abstract_op(a, b).reduce();
        let gr = gamma(&result);
        for x in values(ga) {
            for y in values(gb) {
                let z = concrete_op(x, y, bits);
                assert!(
                    gr & (1 << z) != 0,
                    "{name} at {bits} bits: {x} {name} {y} = {z} is not in {result:?}\n  a = {a:?}\n  b = {b:?}"
                );
            }
        }
        if ga == 0 || gb == 0 {
            assert!(
                result.is_bottom(),
                "{name}: an empty operand must give bottom"
            );
        }
    }
}

#[test]
fn binary_operations_are_sound_for_every_pair_at_3_bits() {
    let elements = all_elements(3);
    let ops = binary_ops();
    for a in &elements {
        for b in &elements {
            check_binary(3, a, b, &ops);
        }
    }
    eprintln!(
        "3-bit elements: {}, pairs: {}",
        elements.len(),
        elements.len().pow(2)
    );
}

#[test]
fn binary_operations_are_sound_for_every_pair_at_4_bits() {
    let elements = all_elements(4);
    let ops = binary_ops();
    for a in &elements {
        for b in &elements {
            check_binary(4, a, b, &ops);
        }
    }
    eprintln!(
        "4-bit elements: {}, pairs: {}",
        elements.len(),
        elements.len().pow(2)
    );
}

#[test]
fn unary_operations_and_casts_are_sound_for_every_element() {
    for bits in [3u32, 4] {
        for a in &all_elements(bits) {
            let ga = gamma(a);
            let not = a.not().reduce();
            let neg = a.neg().reduce();
            let pop = a.popcount(4).reduce();
            let trunc = a.trunc(bits - 1).reduce();
            for x in values(ga) {
                assert!(
                    gamma(&not) & (1 << (!x & m(bits))) != 0,
                    "not {a:?} -> {not:?} misses {x}"
                );
                assert!(
                    gamma(&neg) & (1 << (x.wrapping_neg() & m(bits))) != 0,
                    "neg {a:?} misses {x}"
                );
                assert!(
                    gamma(&pop) & (1 << x.count_ones()) != 0,
                    "popcount {a:?} -> {pop:?} misses {x}"
                );
                assert!(
                    gamma(&trunc) & (1 << (x & m(bits - 1))) != 0,
                    "trunc {a:?} -> {trunc:?} misses {x}"
                );
            }
            if bits == 3 {
                // Widening casts land in 4 bits, still enumerable.
                let (z, s) = (a.zext(4).reduce(), a.sext(4).reduce());
                for x in values(ga) {
                    assert!(gamma(&z) & (1 << x) != 0, "zext {a:?} -> {z:?} misses {x}");
                    let extended = sext(x, 3) as u64 & m(4);
                    assert!(
                        gamma(&s) & (1 << extended) != 0,
                        "sext {a:?} -> {s:?} misses {x}"
                    );
                }
            }
        }
    }
}

#[test]
fn join_and_widen_contain_both_arguments() {
    for bits in [3u32, 4] {
        let elements = all_elements(bits);
        for (i, a) in elements.iter().enumerate() {
            let step = if bits == 3 { 1 } else { 23 };
            for b in elements.iter().skip(i % step).step_by(step) {
                let both = gamma(a) | gamma(b);
                let join = a.join(b).reduce();
                let widen = a.widen(b).reduce();
                assert_eq!(
                    both & !gamma(&join),
                    0,
                    "join of {a:?} and {b:?} = {join:?}"
                );
                assert_eq!(
                    both & !gamma(&widen),
                    0,
                    "widen of {a:?} against {b:?} = {widen:?}"
                );
            }
        }
    }
}

#[test]
fn widening_chains_stabilise() {
    // Feed an increasing sequence through widen-then-reduce, as a loop phi
    // would; the approximation must stop changing well within the bound.
    for bits in [3u32, 4] {
        let elements = all_elements(bits);
        for start in elements.iter().step_by(7) {
            let mut state = *start;
            let mut changes = 0;
            for next in elements.iter().step_by(5) {
                let widened = state.join(next).widen(&state).reduce();
                if widened != state {
                    changes += 1;
                    state = widened;
                }
            }
            assert!(
                changes <= 2 * bits as usize + 2,
                "{changes} changes from {start:?}"
            );
        }
    }
}

/// How often is the reduced product strictly more precise than running the
/// two domains side by side and intersecting their answers at the end?
#[test]
fn product_precision_compared_with_the_two_domains_run_separately() {
    let bits = 3u32;
    let elements = all_elements(bits);
    let (mut cases, mut tighter, mut equal, mut looser) = (0u64, 0u64, 0u64, 0u64);
    let mut worst: Option<String> = None;
    for (name, abstract_op, _) in binary_ops() {
        for a in &elements {
            for b in &elements {
                if a.is_bottom() || b.is_bottom() {
                    continue;
                }
                let product = gamma(&abstract_op(a, b).reduce());
                let single = |d: Domains| {
                    let result = abstract_op(&a.restrict(d), &b.restrict(d))
                        .reduce()
                        .restrict(d);
                    match d {
                        Domains::IntervalOnly => range_set(result.range()),
                        _ => known_set(result.known()),
                    }
                };
                let separate = single(Domains::IntervalOnly) & single(Domains::KnownBitsOnly);
                cases += 1;
                if product == separate {
                    equal += 1;
                } else if product & !separate == 0 {
                    tighter += 1;
                } else {
                    looser += 1;
                    worst.get_or_insert_with(|| format!("{name}: {a:?} , {b:?}"));
                }
            }
        }
    }
    eprintln!(
        "product vs separate domains at {bits} bits over {cases} (op, a, b) cases: strictly tighter {tighter}, equal {equal}, not a subset {looser}"
    );
    if let Some(example) = worst {
        eprintln!("first case where the product is not a subset: {example}");
    }
    assert!(tighter > 0, "reduction must buy something");
}

// ------------------------------------------------------------------------
// The existing interval domain, checked the same way. The first test covers
// exactly the operations the product relies on; the two ignored ones record
// why `meet` and wrapping `shr_const` are not among them.

#[test]
fn existing_circle_range_operations_used_by_the_product_are_sound_at_4_bits() {
    let bits = 4u32;
    let ranges = all_ranges(bits);
    for a in &ranges {
        let ga = range_set(a);
        for mask_value in 0..16u64 {
            let r = range_set(&a.and_const(mask_value));
            for x in values(ga) {
                assert!(
                    r & (1 << (x & mask_value)) != 0,
                    "and_const {a:?} & {mask_value}"
                );
            }
        }
        for new_bits in [2u32, 3, 4] {
            let r = range_set(&a.cast_unsigned(new_bits));
            for x in values(ga) {
                assert!(
                    r & (1 << (x & m(new_bits))) != 0,
                    "cast {a:?} to {new_bits}"
                );
            }
        }
        let wraps = !a.is_top() && !a.is_bottom() && a.lo() > (a.hi().wrapping_sub(1) & m(bits));
        if !wraps {
            for k in 0..=bits {
                let r = range_set(&a.shr_const(k));
                for x in values(ga) {
                    let y = if k >= bits { 0 } else { x >> k };
                    assert!(r & (1 << y) != 0, "shr_const {a:?} >> {k}");
                }
            }
        }
        for b in &ranges {
            let gb = range_set(b);
            let (join, widen) = (range_set(&a.join(b)), range_set(&a.widen(b)));
            assert_eq!((ga | gb) & !join, 0, "join {a:?} {b:?}");
            assert_eq!((ga | gb) & !widen, 0, "widen {a:?} {b:?}");
            let (add, sub) = (range_set(&a.add(b)), range_set(&a.sub(b)));
            for x in values(ga) {
                for y in values(gb) {
                    assert!(add & (1 << ((x + y) & 15)) != 0, "add {a:?} {b:?}");
                    assert!(
                        sub & (1 << (x.wrapping_sub(y) & 15)) != 0,
                        "sub {a:?} {b:?}"
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "fails: CircleRange::meet drops common members when two arcs overlap at both ends"]
fn existing_circle_range_meet_keeps_every_common_member() {
    for a in &all_ranges(4) {
        for b in &all_ranges(4) {
            let common = range_set(a) & range_set(b);
            let meet = range_set(&a.meet(b));
            assert_eq!(common & !meet, 0, "{a:?} meet {b:?} = {:?}", a.meet(b));
        }
    }
}

#[test]
#[ignore = "fails: CircleRange::shr_const drops members of arcs that wrap past zero"]
fn existing_circle_range_shr_const_is_sound_on_wrapping_arcs() {
    for a in &all_ranges(4) {
        for k in 0..=4u32 {
            let r = range_set(&a.shr_const(k));
            for x in values(range_set(a)) {
                let y = if k >= 4 { 0 } else { x >> k };
                assert!(
                    r & (1 << y) != 0,
                    "{a:?} >> {k} = {:?} misses {x} >> {k}",
                    a.shr_const(k)
                );
            }
        }
    }
}
