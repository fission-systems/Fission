//! The folding constructors (`SymExpr::new_*`) against the raw variants.
//!
//! A constructor may return something simpler than the node it was asked
//! for, never something different: the same sort, and a value no input can
//! tell apart. The oracle is the circuit -- both forms are lowered into one
//! AIG and a miter must be UNSAT -- and the table below pins which folds
//! happen at all, since a fold that silently stops firing computes the same
//! values.

use fission_solver::aig::{AigLit, AigManager};
use fission_solver::cnf::CnfBuilder;
use fission_solver::sat::SatSolver;
use fission_solver::{Sort, SymExpr};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn b(e: SymExpr) -> Box<SymExpr> {
    Box::new(e)
}

fn mask(w: u32) -> u64 {
    if w == 64 {
        u64::MAX
    } else {
        (1 << w) - 1
    }
}

/// One expression built twice: through the constructors and as raw nodes.
struct Pair {
    folded: SymExpr,
    raw: SymExpr,
}

const WIDTHS: [u32; 4] = [1, 3, 4, 8];

fn leaf(rng: &mut Rng, vars: &[Vec<SymExpr>], w: u32) -> Pair {
    let e = match rng.below(5) {
        0 => SymExpr::new_const(0, w),
        1 => SymExpr::new_const(mask(w), w),
        2 => SymExpr::new_const(rng.next() & mask(w), w),
        _ => vars[w as usize][rng.below(2) as usize].clone(),
    };
    Pair {
        folded: e.clone(),
        raw: e,
    }
}

/// A `w`-bit pair. Operands of the zero-extending operations are sometimes
/// narrower; the signed comparisons get equal widths, as they require.
fn term(rng: &mut Rng, vars: &[Vec<SymExpr>], w: u32, depth: u32) -> Pair {
    if depth == 0 {
        return leaf(rng, vars, w);
    }
    let narrower = |rng: &mut Rng| {
        let smaller: Vec<u32> = WIDTHS.iter().copied().filter(|&v| v <= w).collect();
        smaller[rng.below(smaller.len() as u64) as usize]
    };
    // Usually the same operand twice, so `x - x` and friends come up.
    let pair_of = |rng: &mut Rng, wa: u32, wb: u32| {
        let a = term(rng, vars, wa, depth - 1);
        let same = wa == wb && rng.below(3) == 0;
        let b_ = if same {
            Pair {
                folded: a.folded.clone(),
                raw: a.raw.clone(),
            }
        } else {
            term(rng, vars, wb, depth - 1)
        };
        (a, b_)
    };
    type New = fn(SymExpr, SymExpr) -> SymExpr;
    type Raw = fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr;
    let zext: [(New, Raw); 4] = [
        (SymExpr::new_add, SymExpr::Add),
        (SymExpr::new_sub, SymExpr::Sub),
        (SymExpr::new_and, SymExpr::And),
        (SymExpr::new_xor, SymExpr::Xor),
    ];
    let pick = rng.below(6);
    if pick < 4 {
        let (new, raw) = zext[pick as usize];
        let wn = narrower(rng);
        let (x, y) = if rng.below(2) == 0 {
            pair_of(rng, w, wn)
        } else {
            pair_of(rng, wn, w)
        };
        return Pair {
            folded: new(x.folded, y.folded),
            raw: raw(b(x.raw), b(y.raw)),
        };
    }
    if pick == 4 {
        let x = term(rng, vars, w, depth - 1);
        return Pair {
            folded: SymExpr::new_not(x.folded),
            raw: SymExpr::Xor(b(x.raw), b(SymExpr::new_const(mask(w), w))),
        };
    }
    // A comparison, widened back to `w` bits so it can sit anywhere.
    let wo = WIDTHS[rng.below(4) as usize];
    let cmp: [(New, Raw, bool); 6] = [
        (SymExpr::new_eq, SymExpr::Eq, false),
        (SymExpr::new_neq, SymExpr::Neq, false),
        (SymExpr::new_ult, SymExpr::Ult, false),
        (SymExpr::new_slt, SymExpr::Slt, true),
        (SymExpr::new_sle, SymExpr::Sle, true),
        (SymExpr::new_sgt, |a, b| SymExpr::Slt(b, a), true),
    ];
    let (new, raw, signed) = cmp[rng.below(6) as usize];
    let (x, y) = if signed {
        pair_of(rng, wo, wo)
    } else {
        let wn = narrower(rng).min(wo);
        pair_of(rng, wo, wn)
    };
    let flag_folded = new(x.folded, y.folded);
    let flag_raw = raw(b(x.raw), b(y.raw));
    let zero = SymExpr::new_const(0, w);
    Pair {
        folded: SymExpr::Ite {
            cond: b(flag_folded),
            t: b(SymExpr::new_const(mask(w), w)),
            f: b(zero.clone()),
        },
        raw: SymExpr::Ite {
            cond: b(flag_raw),
            t: b(SymExpr::new_const(mask(w), w)),
            f: b(zero),
        },
    }
}

fn can_differ(aig: &mut AigManager, a: &[AigLit], b: &[AigLit]) -> bool {
    assert_eq!(a.len(), b.len());
    let mut differ = AigLit::FALSE;
    for (&x, &y) in a.iter().zip(b) {
        let bit = aig.add_xor(x, y);
        differ = aig.add_or(differ, bit);
    }
    let mut cnf = CnfBuilder::new();
    aig.to_cnf(&mut cnf);
    cnf.assert_lit(differ);
    let mut sat = SatSolver::new();
    for clause in &cnf.clauses {
        if !sat.add_clause(clause.0.clone()) {
            return false;
        }
    }
    sat.solve()
}

#[test]
fn constructors_compute_what_the_raw_nodes_compute() {
    let mut rng = Rng(0xF01D_0000_C0DE_0001);
    let vars: Vec<Vec<SymExpr>> = (0..=8u32)
        .map(|w| {
            ["x", "y"]
                .iter()
                .map(|n| SymExpr::new_var(&format!("{n}{w}"), w.max(1)))
                .collect()
        })
        .collect();
    let mut folded_away = 0;
    for case in 0..1500 {
        let w = WIDTHS[rng.below(4) as usize];
        let depth = 1 + rng.below(3) as u32;
        let Pair { folded, raw } = term(&mut rng, &vars, w, depth);
        assert_eq!(
            folded.get_sort(),
            raw.get_sort(),
            "case {case}: {folded:?} vs {raw:?}"
        );
        if folded != raw {
            folded_away += 1;
        }
        let mut aig = AigManager::new();
        let f = aig.lower_expr(&folded);
        let r = aig.lower_expr(&raw);
        assert!(
            aig.unsupported().is_empty(),
            "case {case}: {:?}",
            aig.unsupported()
        );
        assert!(
            !can_differ(&mut aig, &f, &r),
            "case {case}: the constructors changed the value of {raw:?} into {folded:?}"
        );
    }
    assert!(
        folded_away > 500,
        "only {folded_away} cases folded anything"
    );
}

/// Which folds happen. Each is the simplification its constructor promises;
/// a fold that changes the width is not one.
#[test]
fn constructors_fold_exactly_these_shapes() {
    let x = SymExpr::new_var("x", 8);
    let c = |v: u64, w: u32| SymExpr::new_const(v, w);
    let mem_read = SymExpr::ArraySelect {
        array: b(SymExpr::new_array_var("mem", 8, 8)),
        index: b(x.clone()),
    };
    let wide = SymExpr::new_var("wide", 100);

    // Identities that keep an operand: only while it is at least as wide.
    assert_eq!(SymExpr::new_add(x.clone(), c(0, 8)), x);
    assert_eq!(SymExpr::new_add(c(0, 4), x.clone()), x);
    assert_eq!(SymExpr::new_sub(x.clone(), c(0, 8)), x);
    assert_eq!(SymExpr::new_xor(x.clone(), c(0, 8)), x);
    assert_eq!(SymExpr::new_xor(c(0, 8), x.clone()), x);
    assert_eq!(SymExpr::new_and(x.clone(), x.clone()), x);
    for keeps_width in [
        SymExpr::new_add(x.clone(), c(0, 16)),
        SymExpr::new_add(c(0, 16), x.clone()),
        SymExpr::new_sub(x.clone(), c(0, 16)),
        SymExpr::new_xor(x.clone(), c(0, 16)),
        SymExpr::new_xor(c(0, 16), x.clone()),
    ] {
        assert_eq!(
            keeps_width.get_sort(),
            Sort::BitVector(16),
            "{keeps_width:?}"
        );
        assert!(
            !matches!(keeps_width, SymExpr::Var { .. }),
            "{keeps_width:?}"
        );
    }

    // Folds that drop an operand: only a pure bitvector one.
    assert_eq!(SymExpr::new_sub(x.clone(), x.clone()), c(0, 8));
    let y1 = SymExpr::Add(b(SymExpr::new_var("y", 8)), b(c(1, 8)));
    assert_eq!(
        SymExpr::new_sub(y1.clone(), y1.clone()),
        c(0, 8),
        "a compound operand"
    );
    assert_eq!(SymExpr::new_xor(x.clone(), x.clone()), c(0, 8));
    assert_eq!(SymExpr::new_and(x.clone(), c(0, 8)), c(0, 8));
    assert_eq!(SymExpr::new_and(c(0, 4), x.clone()), c(0, 8));
    assert_eq!(SymExpr::new_eq(x.clone(), x.clone()), c(1, 1));
    assert_eq!(SymExpr::new_neq(x.clone(), x.clone()), c(0, 1));
    let m = || mem_read.clone();
    assert!(matches!(SymExpr::new_sub(m(), m()), SymExpr::Sub(..)));
    assert!(matches!(SymExpr::new_xor(m(), m()), SymExpr::Xor(..)));
    assert!(matches!(SymExpr::new_and(m(), c(0, 8)), SymExpr::And(..)));
    assert!(matches!(SymExpr::new_eq(m(), m()), SymExpr::Eq(..)));
    assert!(matches!(SymExpr::new_neq(m(), m()), SymExpr::Neq(..)));

    // Two constants always fold, at the wider width.
    type New = fn(SymExpr, SymExpr) -> SymExpr;
    let all: [(&str, New, fn(u64, u64) -> u64, u32); 10] = [
        ("add", SymExpr::new_add, |a, b| (a + b) & 0xff, 8),
        ("sub", SymExpr::new_sub, |a, b| a.wrapping_sub(b) & 0xff, 8),
        ("and", SymExpr::new_and, |a, b| a & b, 8),
        ("xor", SymExpr::new_xor, |a, b| a ^ b, 8),
        ("eq", SymExpr::new_eq, |a, b| u64::from(a == b), 1),
        ("neq", SymExpr::new_neq, |a, b| u64::from(a != b), 1),
        ("ult", SymExpr::new_ult, |a, b| u64::from(a < b), 1),
        (
            "slt",
            SymExpr::new_slt,
            |a, b| u64::from((a as u8 as i8) < (b as u8 as i8)),
            1,
        ),
        (
            "sle",
            SymExpr::new_sle,
            |a, b| u64::from((a as u8 as i8) <= (b as u8 as i8)),
            1,
        ),
        (
            "sgt",
            SymExpr::new_sgt,
            |a, b| u64::from((a as u8 as i8) > (b as u8 as i8)),
            1,
        ),
    ];
    for (name, new, want, width) in all {
        for (p, q) in [
            (0x80, 0x7f),
            (0x7f, 0x80),
            (0x12, 0x12),
            (0xff, 0x01),
            (0, 0xff),
        ] {
            assert_eq!(
                new(c(p, 8), c(q, 8)),
                c(want(p, q), width),
                "{name}({p:#x}, {q:#x})"
            );
        }
    }
    assert_eq!(SymExpr::new_add(c(0xf, 4), c(0xff, 8)), c(0x0e, 8));
    assert_eq!(SymExpr::new_sub(c(1, 4), c(2, 8)), c(0xff, 8));
    assert_eq!(SymExpr::new_not(c(0x0f, 8)), c(0xf0, 8));
    assert_eq!(
        SymExpr::new_not(x.clone()),
        SymExpr::Xor(b(x.clone()), b(c(0xff, 8)))
    );

    // Nothing folds outside 1..=64 bits.
    assert!(matches!(
        SymExpr::new_add(wide.clone(), c(0, 8)),
        SymExpr::Add(..)
    ));
    assert!(matches!(
        SymExpr::new_xor(c(0, 8), wide.clone()),
        SymExpr::Xor(..)
    ));
    assert!(matches!(
        SymExpr::new_sub(wide.clone(), c(0, 8)),
        SymExpr::Sub(..)
    ));
}

#[test]
fn an_ite_has_its_branches_sort() {
    let cond = SymExpr::new_var("c", 1);
    let ite = |t: SymExpr, f: SymExpr| SymExpr::Ite {
        cond: b(cond.clone()),
        t: b(t),
        f: b(f),
    };
    let f32v = SymExpr::new_float_var("f", 32);
    let bv = |w| SymExpr::new_var("v", w);
    assert_eq!(ite(f32v.clone(), f32v.clone()).get_sort(), Sort::Float(32));
    assert_eq!(ite(f32v.clone(), bv(32)).get_sort(), Sort::Float(32));
    assert_eq!(ite(bv(32), f32v.clone()).get_sort(), Sort::Float(32));
    assert_eq!(ite(f32v.clone(), bv(64)).get_sort(), Sort::BitVector(64));
    assert_eq!(ite(bv(8), bv(16)).get_sort(), Sort::BitVector(16));
    assert_eq!(ite(bv(8), bv(8)).get_sort(), Sort::BitVector(8));
}

#[test]
fn checked_widths_and_float_formats_are_the_operands() {
    use fission_solver::ast::{checked_float_format, FloatFormat};
    assert_eq!(SymExpr::new_var("x", 13).checked_bit_width(), Ok(13));
    assert_eq!(SymExpr::new_float_var("f", 64).checked_bit_width(), Ok(64));
    assert_eq!(
        SymExpr::new_array_var("m", 8, 16).checked_bit_width(),
        Ok(16)
    );
    assert_eq!(
        checked_float_format(&SymExpr::new_float_var("f", 32)),
        Some(FloatFormat::Binary32)
    );
    assert_eq!(
        checked_float_format(&SymExpr::new_const(0, 64)),
        Some(FloatFormat::Binary64)
    );
    assert_eq!(checked_float_format(&SymExpr::new_var("h", 16)), None);
    assert_eq!(Sort::Float(32).expect_bv(), 32);
    assert_eq!(Sort::BitVector(7).expect_bv(), 7);
}
