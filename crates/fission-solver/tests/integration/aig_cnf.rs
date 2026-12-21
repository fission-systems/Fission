//! FVI-12. Compare projected models, including the auxiliary assignments,
//! with direct Boolean and integer evaluation. No Lean dependency.
use fission_solver::aig::{AigLit, AigManager};
use fission_solver::cnf::{CnfBuilder, Lit};
use fission_solver::sat::SatSolver;
use fission_solver::theory::bitvector::BvTheorySolver;
use fission_solver::SymExpr;

fn read(mask: u32, lit: Lit) -> bool {
    assert_ne!(lit.0, 0);
    (mask & (1 << (lit.var() - 1)) != 0) != lit.is_negated()
}

fn satisfies(mask: u32, cnf: &CnfBuilder) -> bool {
    cnf.clauses
        .iter()
        .all(|c| c.0.iter().any(|&l| read(mask, l)))
}

#[test]
fn signed_gate_models_are_exact_for_each_input_pair() {
    for signs in 0..4 {
        let mut cnf = CnfBuilder::new();
        // Sparse AIG IDs. Allocate the output first, as add_and_gate does.
        let a = AigLit::new(2, signs & 1 != 0);
        let b = AigLit::new(7, signs & 2 != 0);
        cnf.add_and_gate(11, a, b);
        let x = cnf.get_cnf_lit(AigLit::new(2, false));
        let y = cnf.get_cnf_lit(AigLit::new(7, false));
        let z = cnf.get_cnf_lit(AigLit::new(11, false));
        assert_eq!(cnf.num_vars(), 3);
        assert_eq!(cnf.clauses.len(), 3);
        for mask in 0..8 {
            let expected = (read(mask, x) ^ (signs & 1 != 0)) && (read(mask, y) ^ (signs & 2 != 0));
            assert_eq!(satisfies(mask, &cnf), read(mask, z) == expected);
        }
    }
}

#[test]
fn shared_nodes_and_incremental_roots_preserve_projection() {
    let mut aig = AigManager::new();
    let [a, b, c] = <[_; 3]>::try_from(aig.add_var(1, 3)).unwrap();
    let shared = aig.add_and(a, b.not());
    assert_eq!(aig.add_and(b.not(), a), shared);
    assert_eq!(aig.add_and(shared, shared.not()), AigLit::FALSE);
    assert_eq!(aig.add_and(AigLit::TRUE, shared), shared);
    let mut cnf = CnfBuilder::new();
    cnf.assert_lit(AigLit::TRUE);
    aig.to_cnf(&mut cnf);
    assert_eq!(cnf.clauses.len(), 3);
    assert_eq!(cnf.get_cnf_var_for_aig(c.index()), 0);
    let first = cnf.clauses.clone();
    let root = aig.add_and(shared, c);
    cnf.assert_lit(root.not());
    aig.to_cnf(&mut cnf);
    aig.to_cnf(&mut cnf);
    assert_eq!(cnf.clauses.len(), 7);
    assert!(cnf.clauses.starts_with(&first));
    let [x, y, z] = [a, b, c].map(|l| cnf.get_cnf_lit(l));
    assert_eq!(cnf.num_vars(), 5);
    let mut multiplicity = [0; 8];
    for mask in 0..32 {
        if satisfies(mask, &cnf) {
            let index = [x, y, z]
                .iter()
                .rev()
                .fold(0, |v, &l| 2 * v + usize::from(read(mask, l)));
            multiplicity[index] += 1;
        }
    }
    // Only (a,b,c) = (1,0,1) violates !(a && !b && c).
    assert_eq!(multiplicity, [1, 1, 1, 1, 1, 0, 1, 1]);
    cnf.assert_lit(AigLit::FALSE);
    assert!(!(0..32).any(|mask| satisfies(mask, &cnf)));
}

fn pin(cnf: &mut CnfBuilder, bits: &[AigLit], word: u32) {
    for (i, &lit) in bits.iter().enumerate() {
        cnf.assert_lit(if word & (1 << i) == 0 { lit.not() } else { lit });
    }
}

fn check_word(x: u32, y: u32, carry: u32) {
    let mut aig = AigManager::new();
    let a = aig.add_var(1, 3);
    let b = aig.add_var(2, 2);
    let cin = aig.add_var(3, 1)[0];
    let sum = aig.add_ripple_carry_adder(&a, &b, cin);
    let eq = aig.add_eq(&a, &b);
    let xor = aig.add_xor(a[1], b[1]);
    let select = aig.add_ite(cin, eq, xor);
    assert!(aig.unsupported().is_empty());
    let mut cnf = CnfBuilder::new();
    pin(&mut cnf, &a, x);
    pin(&mut cnf, &b, y);
    pin(&mut cnf, &[cin], carry);
    aig.to_cnf(&mut cnf);
    let chosen = if carry == 1 { x == y } else { (x ^ y) & 2 != 0 };
    assert_eq!(sum.len(), 3);
    let mut outputs = sum;
    outputs.extend([eq, xor, select]);
    let expected = ((x + y + carry) & 7)
        | (u32::from(x == y) << 3)
        | (u32::from((x ^ y) & 2 != 0) << 4)
        | (u32::from(chosen) << 5);

    // The expected tuple must have a model. Each opposite bit must be
    // impossible even with all the other outputs left unconstrained.
    let base = cnf.clauses.len();
    pin(&mut cnf, &outputs, expected);
    assert_eq!(solve(&cnf), Some(true), "x={x} y={y} carry={carry}");
    for (i, &output) in outputs.iter().enumerate() {
        cnf.clauses.truncate(base);
        pin(&mut cnf, &[output], (expected >> i) ^ 1);
        assert_eq!(
            solve(&cnf),
            Some(false),
            "wrong output bit {i} for x={x} y={y} carry={carry}"
        );
    }
}

fn solve(cnf: &CnfBuilder) -> Option<bool> {
    let mut sat = SatSolver::new();
    if cnf.clauses.iter().all(|c| sat.add_clause(c.0.clone())) {
        sat.solve_limited(None, &[])
    } else {
        Some(false)
    }
}

#[test]
fn mixed_width_sum_equality_and_mux_match_direct_evaluation() {
    for x in 0..8 {
        for y in 0..4 {
            check_word(x, y, 0);
            check_word(x, y, 1);
        }
    }
}

#[test]
fn reconstructed_model_distinguishes_exact_and_unassigned_bits() {
    let x = SymExpr::new_var("circuit_x", 3);
    let y = SymExpr::new_var("circuit_y", 3);
    let free = SymExpr::new_var("not_in_query", 3);
    let mut bv = BvTheorySolver::new();
    for (input, n) in [(&x, 6), (&y, 3)] {
        bv.assert_expr(&SymExpr::Eq(
            Box::new(input.clone()),
            Box::new(SymExpr::new_const(n, 3)),
        ));
    }
    let mut sat = SatSolver::new();
    assert!(bv.load_into_sat(&mut sat));
    assert_eq!(sat.solve_limited(None, &[]), Some(true));
    // These gates were not present in the SAT call.
    let sum = SymExpr::Add(Box::new(x), Box::new(y));
    assert_eq!(bv.evaluate_expr_in_model_with_status(&sat, &sum), (1, true));
    assert_eq!(
        bv.evaluate_expr_in_model_with_status(&sat, &free),
        (0, false)
    );
    assert!(bv.unsupported().is_empty());
}
