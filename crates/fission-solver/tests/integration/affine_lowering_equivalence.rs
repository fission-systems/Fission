//! The modular affine pilot against plain bit-blasting.
//!
//! `AigManager` may lower `+`, `-` and multiplication by a constant through a
//! normal form, `(c + sum k_i * t_i) mod 2^w`, instead of the adder and
//! multiplier circuits. The rewrite is only an optimisation, so the oracle is
//! the circuit it replaces: one manager lowers each expression twice, with the
//! pilot on and off, over the same input bits, and a miter -- "some output bit
//! differs" -- must be UNSAT. The pilot also has to decline terms it has no
//! business normalising; which ones is checked by name at the end.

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

/// A random `width`-bit term over three variables per width, mostly affine
/// arithmetic with the non-affine operations mixed in as leaves.
///
/// An operand of `+`, `-` or `*` is sometimes narrower than the node. The
/// circuits zero-extend it, so a narrower sum below a wider one wraps at its
/// own width and the pilot must keep it whole instead of folding its parts
/// into the wider form.
fn term(rng: &mut Rng, vars: &dyn Fn(u32, usize) -> SymExpr, width: u32, depth: u32) -> SymExpr {
    let mask = (1u64 << width) - 1;
    let leaf = |rng: &mut Rng| {
        if rng.below(3) == 0 {
            SymExpr::new_const(rng.next() & mask, width)
        } else {
            vars(width, rng.below(3) as usize)
        }
    };
    if depth == 0 {
        return leaf(rng);
    }
    let sub = |rng: &mut Rng| term(rng, vars, width, depth - 1);
    // An operand of at most `width` bits: usually `width`, sometimes narrower.
    let operand = |rng: &mut Rng| {
        let w = if width > 2 && rng.below(4) == 0 {
            2 + rng.below(u64::from(width) - 2) as u32
        } else {
            width
        };
        term(rng, vars, w, depth - 1)
    };
    // A constant factor, sometimes of a narrower sort than the product.
    let factor = |rng: &mut Rng| {
        let w = if rng.below(4) == 0 { 2 } else { width };
        SymExpr::new_const(rng.next() & ((1u64 << w) - 1), w)
    };
    let arith = |rng: &mut Rng, make: fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr| {
        if rng.below(2) == 0 {
            make(b(sub(rng)), b(operand(rng)))
        } else {
            make(b(operand(rng)), b(sub(rng)))
        }
    };
    match rng.below(11) {
        0 | 1 => arith(rng, SymExpr::Add),
        2 | 3 => arith(rng, SymExpr::Sub),
        4 => SymExpr::Mul(b(sub(rng)), b(factor(rng))),
        5 => SymExpr::Mul(b(factor(rng)), b(sub(rng))),
        6 => arith(rng, SymExpr::Mul),
        7 => SymExpr::Xor(b(sub(rng)), b(sub(rng))),
        8 => SymExpr::Ite {
            cond: b(SymExpr::Ult(b(sub(rng)), b(sub(rng)))),
            t: b(sub(rng)),
            f: b(sub(rng)),
        },
        9 => SymExpr::Shl(b(sub(rng)), b(sub(rng))),
        _ => leaf(rng),
    }
}

/// Whether some bit of `a` can differ from the same bit of `b`.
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
fn the_affine_pilot_computes_what_the_circuits_compute() {
    let mut rng = Rng(0x0AFF_1E5E_ED00_0001);
    let vars: Vec<Vec<SymExpr>> = (0..=6u32)
        .map(|w| {
            ["x", "y", "z"]
                .iter()
                .map(|n| SymExpr::new_var(&format!("{n}{w}"), w.max(1)))
                .collect()
        })
        .collect();
    let mut rewritten = 0u64;
    for case in 0..300 {
        let width = [3u32, 4, 6][rng.below(3) as usize];
        let depth = 1 + rng.below(4) as u32;
        let expr = term(&mut rng, &|w, i| vars[w as usize][i].clone(), width, depth);

        let mut aig = AigManager::new();
        aig.set_modular_affine_enabled(true);
        let with_pilot = aig.lower_expr(&expr);
        rewritten += aig.lowering_stats().modular_affine_rewrites;
        aig.set_modular_affine_enabled(false);
        let without = aig.lower_expr(&expr);
        assert!(aig.unsupported().is_empty(), "case {case}: {expr:?}");
        assert!(
            !can_differ(&mut aig, &with_pilot, &without),
            "case {case}: the pilot changed the value of {expr:?}"
        );
    }
    // The control: a run in which the pilot never fired would compare the
    // circuits with themselves.
    assert!(rewritten > 150, "the pilot rewrote only {rewritten} nodes");
}

/// The pilot rewrites only a node built from pure bitvector parts. Each
/// expression here is `t * 3 + y` around a leaf `t` that is not one, for a
/// different reason; the controls are the same shape around leaves that are.
#[test]
fn the_affine_pilot_declines_terms_that_are_not_pure_bitvectors() {
    let var = |id: u32, bits: u32| SymExpr::Var {
        id,
        name: format!("v{id}"),
        sort: Sort::BitVector(bits),
    };
    let around = |leaf: SymExpr, width: u32| {
        // Adding the same independent variable twice makes the affine form
        // count as simplified even when word simplification folds `* 3` into
        // an identity at width 1.
        let y = var(910_000, width);
        SymExpr::Add(
            b(SymExpr::Add(
                b(SymExpr::Mul(b(leaf), b(SymExpr::new_const(3, width)))),
                b(y.clone()),
            )),
            b(y),
        )
    };
    let rewrites = |expr: &SymExpr| {
        let mut aig = AigManager::new();
        assert!(aig.modular_affine_enabled());
        let _ = aig.lower_expr(expr);
        aig.lowering_stats().modular_affine_rewrites
    };

    let x8 = var(910_001, 8);
    let y8 = var(910_002, 8);
    let x16 = var(910_003, 16);
    let c1 = SymExpr::Eq(b(x8.clone()), b(y8.clone()));
    let float = SymExpr::new_float_var("f", 8);
    let conflicting = var(910_001, 16); // the id of `x8`, at another width

    let declined = [
        (
            "shift by a narrower amount",
            SymExpr::Shl(b(x16.clone()), b(x8.clone())),
            16,
        ),
        (
            "signed division of mixed widths",
            SymExpr::Sdiv(b(x16.clone()), b(x8.clone())),
            16,
        ),
        (
            "signed comparison of mixed widths",
            SymExpr::Slt(b(x16.clone()), b(x8.clone())),
            1,
        ),
        (
            "ite over an 8-bit condition",
            SymExpr::Ite {
                cond: b(x8.clone()),
                t: b(y8.clone()),
                f: b(x8.clone()),
            },
            8,
        ),
        (
            "ite with a float branch",
            SymExpr::Ite {
                cond: b(c1.clone()),
                t: b(float.clone()),
                f: b(x8.clone()),
            },
            8,
        ),
        (
            "extract past the top bit",
            SymExpr::Extract {
                expr: b(x8.clone()),
                lsb: 4,
                size: 8,
            },
            8,
        ),
        (
            "concat wider than 64 bits",
            SymExpr::Concat(b(var(910_004, 60)), b(x16.clone())),
            64,
        ),
        (
            "sum over a conflicting variable",
            SymExpr::Add(b(x8.clone()), b(conflicting.clone())),
            16,
        ),
        (
            "comparison of a conflicting variable",
            SymExpr::Ult(b(conflicting.clone()), b(x8.clone())),
            1,
        ),
        (
            "product with a float",
            SymExpr::Xor(b(float.clone()), b(x8.clone())),
            8,
        ),
        (
            "float comparison",
            SymExpr::FLt(b(float.clone()), b(float.clone())),
            1,
        ),
    ];
    for (why, leaf, width) in declined {
        // The leaf is not decomposed either way; what matters is the node
        // above it, which is pure only if the leaf is.
        let expr = SymExpr::Add(b(leaf), b(SymExpr::new_const(1, width)));
        assert_eq!(rewrites(&expr), 0, "{why}: {expr:?}");
        // And it stays declined when the leaf sits deeper, under `* 3 + y`.
        let SymExpr::Add(leaf, _) = expr else {
            unreachable!()
        };
        assert_eq!(rewrites(&around(*leaf, width)), 0, "{why}, nested");
    }

    let accepted = [
        (
            "shift of equal widths",
            SymExpr::Shl(b(x8.clone()), b(y8.clone())),
            8,
        ),
        (
            "signed division of equal widths",
            SymExpr::Sdiv(b(x8.clone()), b(y8.clone())),
            8,
        ),
        (
            "signed comparison",
            SymExpr::Slt(b(x8.clone()), b(y8.clone())),
            1,
        ),
        (
            "unsigned comparison",
            SymExpr::Ult(b(x8.clone()), b(y8.clone())),
            1,
        ),
        (
            "ite over a 1-bit condition",
            SymExpr::Ite {
                cond: b(c1.clone()),
                t: b(y8.clone()),
                f: b(x8.clone()),
            },
            8,
        ),
        (
            "extract within the source",
            SymExpr::Extract {
                expr: b(x16.clone()),
                lsb: 8,
                size: 8,
            },
            8,
        ),
        (
            "concat of 64 bits",
            SymExpr::Concat(b(var(910_005, 48)), b(x16.clone())),
            64,
        ),
        ("xor", SymExpr::Xor(b(x8.clone()), b(y8.clone())), 8),
    ];
    for (why, leaf, width) in accepted {
        assert!(rewrites(&around(leaf, width)) > 0, "{why}");
    }
}

/// A variable stays pure across calls: lowering it once, then a form over
/// it, still rewrites the form.
#[test]
fn a_variable_seen_in_an_earlier_call_is_still_pure() {
    let x = SymExpr::new_var("x", 8);
    let form = SymExpr::Add(
        b(SymExpr::Mul(b(x.clone()), b(SymExpr::new_const(3, 8)))),
        b(SymExpr::new_var("y", 8)),
    );
    let mut aig = AigManager::new();
    let _ = aig.lower_expr(&x);
    aig.reset_lowering_stats();
    let _ = aig.lower_expr(&form);
    assert_eq!(aig.lowering_stats().modular_affine_rewrites, 1);
}

/// A variable id an earlier call lowered at another width is not pure in a
/// later one either: the pilot declines the form, while a variable lowered
/// earlier at its own width (the control) still rewrites.
#[test]
fn a_variable_an_earlier_call_saw_at_another_width_is_not_pure() {
    let at = |bits: u32| SymExpr::Var {
        id: 920_001,
        name: "x".to_string(),
        sort: Sort::BitVector(bits),
    };
    let form = SymExpr::Add(
        b(SymExpr::Mul(b(at(8)), b(SymExpr::new_const(3, 8)))),
        b(SymExpr::new_var("y", 8)),
    );
    for (earlier, want) in [(16, 0), (8, 1)] {
        let mut aig = AigManager::new();
        let _ = aig.lower_expr(&at(earlier));
        aig.reset_lowering_stats();
        let _ = aig.lower_expr(&form);
        assert_eq!(
            aig.lowering_stats().modular_affine_rewrites,
            want,
            "x first lowered at {earlier} bits"
        );
    }
}

/// A sum of constants is one constant: one rewrite, and its value.
#[test]
fn a_sum_of_constants_lowers_to_the_constant() {
    let sum = SymExpr::Add(b(SymExpr::new_const(200, 8)), b(SymExpr::new_const(100, 8)));
    let mut aig = AigManager::new();
    let bits = aig.lower_expr(&sum);
    assert_eq!(
        aig.lowering_stats().modular_affine_rewrites,
        0,
        "word simplification folds the constant sum before the affine pilot"
    );
    assert!(aig.lowering_stats().word_rewrite_hits > 0);
    let value = bits
        .iter()
        .enumerate()
        .map(|(i, &bit)| {
            assert!(
                bit == AigLit::TRUE || bit == AigLit::FALSE,
                "a constant bit"
            );
            u64::from(bit == AigLit::TRUE) << i
        })
        .sum::<u64>();
    assert_eq!(value, 300 % 256);
}
