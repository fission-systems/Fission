//! Bounded, test-only observations of the production AIG, CNF and SAT APIs.
use crate::aig::{AigLit, AigManager};
use crate::ast::SymExpr;
use crate::cnf::{parse_dimacs_cnf, Clause, CnfBuilder, Lit};
use crate::sat::{
    solve_pure_bv_certified, verify_drat_rup_proof, CertifiedVerdict, ProofCheckError, SatSolver,
};

fn bit(mask: u32, i: usize) -> bool {
    mask & (1 << i) != 0
}

fn edge(token: u32) -> AigLit {
    AigLit::new(token / 2, bit(token, 0))
}

fn pin(cnf: &mut CnfBuilder, inputs: &[AigLit], mask: u32) {
    for (i, lit) in inputs.iter().enumerate() {
        cnf.assert_lit(if bit(mask, i) { *lit } else { lit.not() });
    }
}

fn solve(cnf: &CnfBuilder) -> Option<SatSolver> {
    let mut sat = SatSolver::new();
    for clause in &cnf.clauses {
        if !sat.add_clause(clause.0.clone()) {
            return None;
        }
    }
    sat.solve_limited(None, &[])
        .expect("unknown verdict")
        .then_some(sat)
}

fn evaluate(aig: &AigManager, cnf: &CnfBuilder, bits: &[AigLit]) -> u32 {
    assert!(aig.unsupported().is_empty());
    let model = solve(cnf).expect("pinned inputs must have a model");
    let (values, exact) = aig.evaluate_literals_in_model(cnf, &model, bits);
    assert!(exact);
    for (&lit, &value) in bits.iter().zip(&values) {
        let id = cnf.get_cnf_var_for_aig(lit.index());
        if id != 0 {
            use crate::sat::LBool;
            let raw = if value != lit.is_inverted() {
                LBool::True
            } else {
                LBool::False
            };
            assert_eq!(model.get_var_value(id), raw);
        }
    }
    values
        .iter()
        .rev()
        .fold(0, |acc, &v| 2 * acc + u32::from(v))
}

fn words(op: &str, [u, v, a, b]: [u32; 4]) -> (u32, u32) {
    assert!((1..=8).contains(&u) && (1..=8).contains(&v));
    let mut aig = AigManager::new();
    let x = aig.add_var(1, u);
    let y = aig.add_var(2, v);
    let mut cnf = CnfBuilder::new();
    pin(&mut cnf, &x, a);
    pin(&mut cnf, &y, b);
    let bits = if op == "equal" {
        vec![aig.add_eq(&x, &y)]
    } else {
        let carry = aig.add_var(3, 1);
        pin(&mut cnf, &carry, b >> v);
        aig.add_ripple_carry_adder(&x, &y, carry[0])
    };
    (bits.len() as u32, evaluate(&aig, &cnf, &bits))
}

fn and_gate(mask: u32, selector: u32) -> u32 {
    let mut aig = AigManager::new();
    let mut cnf = CnfBuilder::new();
    pin(&mut cnf, &aig.add_var(1, 2), mask);
    let z = aig.add_and(edge(selector / 6), edge(selector % 6));
    let code = 2 * z.index() + u32::from(z.is_inverted());
    assert_eq!(aig.node_count(), 2.max(z.index() as usize));
    code * 2 + evaluate(&aig, &cnf, &[z])
}

fn gates(op: &str, mask: u32, selector: u32) -> (u32, u32) {
    let mut aig = AigManager::new();
    let inputs = aig.add_var(1, 3);
    let (x, y, c) = (inputs[0], inputs[1], inputs[2]);
    let mut cnf = CnfBuilder::new();
    pin(&mut cnf, &inputs, mask);
    let output = match op {
        "polarity" => edge(selector).not(),
        "sharing" => {
            let first = aig.add_and(x, y.not());
            let second = aig.add_and(y.not(), if selector == 0 { x } else { x.not() });
            assert_eq!(aig.node_count(), if first == second { 4 } else { 5 });
            let values = evaluate(&aig, &cnf, &[first, second]);
            return (3, values + 4 * u32::from(first == second));
        }
        "or" => aig.add_or(x, y),
        "xor" => aig.add_xor(x, y),
        "mux" => aig.add_ite(x, y, c),
        "adder" => {
            let (sum, carry) = aig.add_full_adder(x, y, c);
            return (2, evaluate(&aig, &cnf, &[sum, carry]));
        }
        _ => panic!("unknown circuit {op}"),
    };
    (1, evaluate(&aig, &cnf, &[output]))
}

fn variable(aig: &mut AigManager, name: &str) -> (SymExpr, AigLit) {
    let e = SymExpr::new_var(name, 1);
    let bits = aig.lower_expr(&e);
    assert_eq!(bits.len(), 1);
    (e, bits[0])
}

fn lower(op: &str, mask: u32, invert: u32) -> (u32, u32) {
    let mut aig = AigManager::new();
    let (x, a) = variable(&mut aig, "x");
    let (y, b) = variable(&mut aig, "y");
    let mut cnf = CnfBuilder::new();
    pin(&mut cnf, &[a, b], mask);
    let [p] = aig.lower_expr(&SymExpr::And(Box::new(x.clone()), Box::new(y.clone())))[..] else {
        panic!()
    };
    let [q] = aig.lower_expr(&SymExpr::Xor(Box::new(x), Box::new(y)))[..] else {
        panic!()
    };
    assert!(aig.unsupported().is_empty());
    if op == "blast" {
        return (2, evaluate(&aig, &cnf, &[p, q]));
    }
    aig.to_cnf(&mut cnf);
    cnf.assert_lit(p);
    cnf.assert_lit(if invert == 0 { q } else { q.not() });
    (1, u32::from(solve(&cnf).is_some()))
}

fn read(mask: u32, l: Lit) -> bool {
    bit(mask, (l.var() - 1) as usize) != l.is_negated()
}

fn holds(mask: u32, clauses: &[Clause]) -> bool {
    clauses.iter().all(|c| c.0.iter().any(|&l| read(mask, l)))
}

fn numbered(n: u32) -> CnfBuilder {
    let mut cnf = CnfBuilder::new();
    for i in 1..=n {
        assert_eq!(cnf.get_cnf_lit(AigLit::new(i, false)), Lit(i as i32));
    }
    cnf
}

fn clauses(op: &str, mask: u32, b: u32) -> bool {
    if op == "rename" {
        let mut cnf = CnfBuilder::new();
        for id in [9, 2] {
            cnf.get_cnf_lit(AigLit::new(id, false));
        }
        let lit = cnf.get_cnf_lit(AigLit::new(if b < 2 { 9 } else { 2 }, bit(b, 0)));
        assert_eq!(cnf.num_vars(), 2);
        return read(mask, lit);
    }
    let mut cnf = numbered(3);
    if op == "assert" {
        cnf.assert_lit(edge(b));
    } else {
        cnf.add_and_gate(3, AigLit::new(1, bit(b, 0)), AigLit::new(2, bit(b, 1)));
        assert_eq!(cnf.clauses.len(), 3);
    }
    holds(mask, &cnf.clauses)
}

fn graph(op: &str, mask: u32, b: u32) -> bool {
    let mut aig = AigManager::new();
    let inputs = aig.add_var(1, 3);
    let mut cnf = numbered(5);
    let d = aig.add_and(inputs[0], inputs[1].not());
    aig.to_cnf(&mut cnf);
    let prefix = cnf.clauses.clone();
    let e = aig.add_and(d, inputs[2]);
    aig.to_cnf(&mut cnf);
    aig.to_cnf(&mut cnf);
    assert_eq!(prefix.len(), 3);
    assert_eq!(cnf.clauses.len(), 6);
    assert!(cnf.clauses.starts_with(&prefix));
    match op {
        "delta" => holds(mask, &cnf.clauses[3..]),
        "graph" => holds(mask, &cnf.clauses),
        "sat" => {
            pin(&mut cnf, &inputs, mask);
            cnf.assert_lit(if b == 0 { e } else { e.not() });
            solve(&cnf).is_some()
        }
        _ => unreachable!(),
    }
}

fn project(mask: u32) -> u32 {
    let mut aig = AigManager::new();
    let inputs = aig.add_var(1, 3);
    let d = aig.add_and(inputs[0], inputs[1].not());
    let e = aig.add_and(d, inputs[2]);
    let mut cnf = CnfBuilder::new();
    pin(&mut cnf, &inputs, mask);
    aig.to_cnf(&mut cnf);
    evaluate(&aig, &cnf, &[d, e])
}

fn proof(op: &str, a: u32, b: u32) -> bool {
    let x = if a == 0 { -1 } else { 1 };
    let (cnf, steps) = if op == "unit" {
        let y = if b == 0 { -2 } else { 2 };
        (
            format!("p cnf 2 4\n{x} 0\n-1 2 0\n1 -2 0\n{y} 0\n"),
            "0\n".to_owned(),
        )
    } else {
        let tail = match b {
            0 => "0\n".to_owned(),
            1 => format!("d {x} 0\n0\n"),
            2 => String::new(),
            _ => unreachable!(),
        };
        (
            format!("p cnf 2 3\n{x} 2 0\n-2 0\n{} 0\n", -x),
            format!("{x} 0\nd {x} 2 0\n{tail}"),
        )
    };
    match verify_drat_rup_proof(&cnf, &[], &steps, Default::default()) {
        Ok(_) => true,
        Err(ProofCheckError::RupCheckFailed { clause, .. }) if clause.is_empty() => false,
        Err(ProofCheckError::MissingEmptyClause) if op == "proof" && b == 2 => false,
        Err(err) => panic!("unexpected checker error {err:?}"),
    }
}

fn refute(a: u32, b: u32) -> bool {
    let x = SymExpr::new_var("x", 1);
    let y = SymExpr::new_var("y", 1);
    let chosen = if a == 0 { x.clone() } else { y.clone() };
    let root = SymExpr::And(Box::new(x), Box::new(y));
    let other = if b == 0 {
        chosen
    } else {
        SymExpr::Xor(Box::new(chosen), Box::new(SymExpr::new_const(1, 1)))
    };
    match solve_pure_bv_certified(&[root, other], &[], &Default::default()) {
        CertifiedVerdict::Sat => false,
        CertifiedVerdict::UnsatCertified(cert) => {
            // The same gate and two roots as Lean, after undoing output-first
            // allocation. Do not credit a certificate for another formula.
            let (n, clauses) = parse_dimacs_cnf(&cert.dimacs_cnf).unwrap();
            assert_eq!(n, 3);
            let ids = if a == 0 { [0, 3, 1, 2] } else { [0, 3, 2, 1] };
            let mut normalized: Vec<_> = clauses
                .iter()
                .map(|clause| {
                    let mut row: Vec<_> = clause
                        .0
                        .iter()
                        .map(|l| ids[l.var() as usize] * l.0.signum())
                        .collect();
                    row.sort_unstable();
                    row
                })
                .collect();
            normalized.sort_unstable();
            let mut expected = [
                vec![-3, 1],
                vec![-3, 2],
                vec![-2, -1, 3],
                vec![-1 - a as i32],
                vec![3],
            ];
            expected.sort_unstable();
            assert_eq!(normalized, expected);
            assert!(cert.assumption_lits.is_empty());
            assert_eq!(cert.drat_proof.trim(), "0");
            true
        }
        v => panic!("inconclusive certificate outcome {v:?}"),
    }
}

pub(super) fn observe(op: &str, args @ [_, _, a, b]: [u32; 4]) -> (u32, u32) {
    let result = match op {
        "and" => return (4, and_gate(a, b)),
        "equal" | "ripple" => return words(op, args),
        "blast" | "query" => return lower(op, a, b),
        "project" => return (2, project(a)),
        "rename" | "gate" | "assert" => clauses(op, a, b),
        "delta" | "graph" | "sat" => graph(op, a, b),
        "unit" | "proof" => proof(op, a, b),
        "refute" => refute(a, b),
        _ => return gates(op, a, b),
    };
    (1, u32::from(result))
}

#[test]
fn certificate_and_propagation_controls() {
    for a in 0..2 {
        assert!(refute(a, 1));
        assert!(!refute(a, 0));
        assert!(proof("unit", a, 1 - a));
        assert!(!proof("unit", a, a));
        assert!(proof("proof", a, 0));
        assert!(!proof("proof", a, 1));
        assert!(!proof("proof", a, 2));
    }
}
