//! `verify_drat_rup_proof` against a reference model.
//!
//! The checker is what makes an `UnsatCertified` verdict trustworthy, so its
//! own oracle cannot be the solver that wrote the proof. Here it is a second,
//! deliberately naive RUP checker -- every clause rescanned until nothing
//! propagates -- run over random small CNFs and random proof steps, and a
//! brute-force enumeration of assignments behind every proof either accepts.

use fission_solver::cnf::{to_dimacs_cnf, Clause, Lit};
use fission_solver::sat::{verify_drat_rup_proof, ProofCheckError, ProofCheckerLimits};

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
    fn lit(&mut self, num_vars: u32) -> i32 {
        let var = 1 + self.below(u64::from(num_vars)) as i32;
        if self.below(2) == 0 {
            var
        } else {
            -var
        }
    }
    fn clause(&mut self, num_vars: u32, max_len: u64) -> Vec<i32> {
        (0..self.below(max_len + 1))
            .map(|_| self.lit(num_vars))
            .collect()
    }
}

fn normalize(lits: &[i32]) -> Vec<i32> {
    let mut out = lits.to_vec();
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether `clause` follows from `active` by unit propagation alone: assume
/// every literal false and propagate until a clause is falsified or nothing
/// changes. A clause holding `x` and `-x` follows trivially.
fn reference_rup(active: &[Vec<i32>], clause: &[i32], num_vars: u32) -> bool {
    let mut value = vec![0i8; num_vars as usize + 1];
    for &lit in clause {
        let want = -(lit.signum() as i8);
        let slot = &mut value[lit.unsigned_abs() as usize];
        if *slot == -want {
            return true;
        }
        *slot = want;
    }
    loop {
        let mut changed = false;
        for c in active {
            let lit_value = |l: i32| value[l.unsigned_abs() as usize] * l.signum() as i8;
            if c.iter().any(|&l| lit_value(l) > 0) {
                continue;
            }
            let open: Vec<i32> = c.iter().copied().filter(|&l| lit_value(l) == 0).collect();
            match open.as_slice() {
                [] => return true,
                [unit] => {
                    value[unit.unsigned_abs() as usize] = unit.signum() as i8;
                    changed = true;
                }
                _ => {}
            }
        }
        if !changed {
            return false;
        }
    }
}

/// Whether some assignment satisfies every clause and assumption.
fn satisfiable(cnf: &[Vec<i32>], assumptions: &[i32], num_vars: u32) -> bool {
    (0..1u32 << num_vars).any(|bits| {
        let holds = |l: i32| ((bits >> (l.unsigned_abs() - 1)) & 1 == 1) == (l > 0);
        assumptions.iter().all(|&l| holds(l)) && cnf.iter().all(|c| c.iter().any(|&l| holds(l)))
    })
}

enum Step {
    Add(Vec<i32>),
    Delete(Vec<i32>),
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Refuted { added: usize, deleted: usize },
    RupFailed { step: usize, clause: Vec<i32> },
    NoEmptyClause,
}

fn reference(cnf: &[Vec<i32>], assumptions: &[i32], steps: &[Step], num_vars: u32) -> Verdict {
    let mut active: Vec<Option<Vec<i32>>> = cnf.iter().map(|c| Some(normalize(c))).collect();
    active.extend(assumptions.iter().map(|&l| Some(vec![l])));
    let (mut added, mut deleted) = (0, 0);
    for (step, s) in steps.iter().enumerate() {
        match s {
            Step::Delete(lits) => {
                let target = normalize(lits);
                if let Some(slot) = active
                    .iter_mut()
                    .rev()
                    .find(|c| c.as_ref() == Some(&target))
                {
                    *slot = None;
                }
                deleted += 1;
            }
            Step::Add(lits) => {
                let clause = normalize(lits);
                let live: Vec<Vec<i32>> = active.iter().flatten().cloned().collect();
                if !reference_rup(&live, &clause, num_vars) {
                    return Verdict::RupFailed { step, clause };
                }
                added += 1;
                if clause.is_empty() {
                    return Verdict::Refuted { added, deleted };
                }
                active.push(Some(clause));
            }
        }
    }
    Verdict::NoEmptyClause
}

fn dimacs(cnf: &[Vec<i32>], num_vars: u32) -> String {
    let clauses: Vec<Clause> = cnf
        .iter()
        .map(|c| Clause(c.iter().map(|&l| Lit(l)).collect()))
        .collect();
    to_dimacs_cnf(&clauses, num_vars)
}

fn drat(steps: &[Step]) -> String {
    let mut out = String::new();
    for s in steps {
        let (prefix, lits) = match s {
            Step::Add(l) => ("", l),
            Step::Delete(l) => ("d ", l),
        };
        out.push_str(prefix);
        for l in lits {
            out.push_str(&format!("{l} "));
        }
        out.push_str("0\n");
    }
    out
}

fn checked(
    cnf: &[Vec<i32>],
    assumptions: &[i32],
    proof: &str,
    num_vars: u32,
    limits: ProofCheckerLimits,
) -> Result<fission_solver::sat::CheckedRefutationReport, ProofCheckError> {
    let assumptions: Vec<Lit> = assumptions.iter().map(|&l| Lit(l)).collect();
    verify_drat_rup_proof(&dimacs(cnf, num_vars), &assumptions, proof, limits)
}

#[test]
fn the_checker_agrees_with_a_reference_rup_checker() {
    let mut rng = Rng(0xD8A7_C4EC_0000_0001);
    let (mut refuted, mut failed, mut open, mut tautologies) = (0, 0, 0, 0);
    for case in 0..3000 {
        let num_vars = 2 + rng.below(4) as u32;
        let cnf: Vec<Vec<i32>> = (0..2 + rng.below(8))
            .map(|_| {
                let mut c = rng.clause(num_vars, 3);
                if c.is_empty() {
                    c.push(rng.lit(num_vars));
                }
                c
            })
            .collect();
        let assumptions: Vec<i32> = (0..rng.below(3)).map(|_| rng.lit(num_vars)).collect();
        let mut steps = Vec::new();
        for _ in 0..1 + rng.below(6) {
            steps.push(match rng.below(6) {
                // Delete a clause that is there, or one that may not be.
                0 => Step::Delete(if rng.below(2) == 0 {
                    cnf[rng.below(cnf.len() as u64) as usize].clone()
                } else {
                    rng.clause(num_vars, 2)
                }),
                1 => Step::Add(Vec::new()),
                _ => Step::Add(rng.clause(num_vars, 3)),
            });
        }
        tautologies += steps
            .iter()
            .filter(|s| matches!(s, Step::Add(c) if c.iter().any(|l| c.contains(&-l))))
            .count();

        let want = reference(&cnf, &assumptions, &steps, num_vars);
        let got = checked(
            &cnf,
            &assumptions,
            &drat(&steps),
            num_vars,
            ProofCheckerLimits::default(),
        );
        match (&want, &got) {
            (Verdict::Refuted { added, deleted }, Ok(report)) => {
                refuted += 1;
                assert_eq!(
                    (report.verified_add_steps, report.delete_steps),
                    (*added, *deleted),
                    "case {case}"
                );
                assert_eq!(report.num_vars, num_vars);
                assert_eq!(report.input_clauses, cnf.len());
                assert_eq!(report.assumption_clauses, assumptions.len());
                assert!(
                    !satisfiable(&cnf, &assumptions, num_vars),
                    "case {case}: a refutation of a satisfiable CNF was accepted"
                );
            }
            (Verdict::RupFailed { step, clause }, Err(ProofCheckError::RupCheckFailed { step: s, clause: c })) => {
                failed += 1;
                assert_eq!((step, clause), (s, &c.iter().map(|l| l.0).collect::<Vec<_>>()), "case {case}");
            }
            (Verdict::NoEmptyClause, Err(ProofCheckError::MissingEmptyClause)) => open += 1,
            _ => panic!("case {case}: reference {want:?}, checker {got:?}\ncnf {cnf:?} assumptions {assumptions:?}\n{}", drat(&steps)),
        }
    }
    // Controls: every outcome, and the tautology path, actually happened.
    assert!(
        refuted > 300 && failed > 300 && open > 100,
        "{refuted} {failed} {open}"
    );
    assert!(tautologies > 100, "{tautologies}");
}

/// The limits are the largest values allowed, not the first refused.
#[test]
fn checker_limits_are_inclusive() {
    // x1, x1 -> x2, x2 -> x3, !x3: refuted by the empty clause after three
    // propagations.
    let cnf = vec![vec![1], vec![-1, 2], vec![-2, 3], vec![-3]];
    let proof = "c a comment\n\n0\n";
    let report = checked(&cnf, &[], proof, 3, ProofCheckerLimits::default()).unwrap();
    let (steps, props) = (1, report.propagations);
    assert!(props > 0);
    let at = ProofCheckerLimits {
        max_steps: steps,
        max_propagations: props,
    };
    assert!(checked(&cnf, &[], proof, 3, at).is_ok());
    let fewer_steps = ProofCheckerLimits {
        max_steps: steps - 1,
        ..at
    };
    assert_eq!(
        checked(&cnf, &[], proof, 3, fewer_steps).unwrap_err(),
        ProofCheckError::ResourceLimitExceeded {
            kind: "steps",
            limit: 0
        }
    );
    let fewer_props = ProofCheckerLimits {
        max_propagations: props - 1,
        ..at
    };
    assert_eq!(
        checked(&cnf, &[], proof, 3, fewer_props).unwrap_err(),
        ProofCheckError::ResourceLimitExceeded {
            kind: "propagations",
            limit: props - 1
        }
    );
}

#[test]
fn checker_refuses_literals_outside_the_declared_variables() {
    let cnf = vec![vec![1], vec![-1, 2], vec![-2]];
    let ok = |assumptions: &[i32], proof: &str| {
        checked(&cnf, assumptions, proof, 2, ProofCheckerLimits::default())
    };
    assert!(ok(&[2], "0\n").is_ok(), "the last variable is in range");
    assert_eq!(
        ok(&[-3], "0\n").unwrap_err(),
        ProofCheckError::UnknownAssumptionVariable {
            lit: Lit(-3),
            num_vars: 2
        }
    );
    assert!(ok(&[], "2 0\nd 2 -1 0\n0\n").is_ok_and(|r| r.delete_steps == 1));
    for (proof, step, lit) in [
        ("d 1 3 0\n0\n", 0, 3),
        ("2 0\nd -3 0\n0\n", 1, -3),
        ("-1 3 0\n0\n", 0, 3),
    ] {
        assert_eq!(
            ok(&[], proof).unwrap_err(),
            ProofCheckError::UnknownVariable {
                step,
                lit: Lit(lit),
                num_vars: 2
            },
            "{proof:?}"
        );
    }
}

#[test]
fn drat_parse_errors_name_the_line() {
    let cnf = vec![vec![1], vec![-1]];
    let err = |proof: &str| match checked(&cnf, &[], proof, 1, ProofCheckerLimits::default()) {
        Err(ProofCheckError::InvalidDrat(msg)) => msg,
        other => panic!("{proof:?}: {other:?}"),
    };
    assert!(err("c note\n1 0\n1 x 0\n").starts_with("line 3: invalid literal `x`"));
    assert!(err("\n1 0 1\n").starts_with("line 2: unexpected token `1`"));
    assert!(err("d 1\n").starts_with("line 1: missing clause terminator"));
    // A line that is neither blank nor a comment is a step even if it starts
    // with a blank: `  0` is the empty clause.
    assert!(checked(&cnf, &[], "  0\n", 1, ProofCheckerLimits::default()).is_ok());
}

#[test]
fn checker_errors_read_as_what_went_wrong() {
    let cases = [
        (
            ProofCheckError::InvalidCnf("x".into()),
            "invalid DIMACS CNF: x",
        ),
        (
            ProofCheckError::InvalidDrat("y".into()),
            "invalid DRAT text: y",
        ),
        (
            ProofCheckError::UnknownVariable {
                step: 4,
                lit: Lit(-7),
                num_vars: 5,
            },
            "DRAT step 4 references literal -7 outside declared num_vars 5",
        ),
        (
            ProofCheckError::UnknownAssumptionVariable {
                lit: Lit(9),
                num_vars: 5,
            },
            "assumption literal 9 outside declared num_vars 5",
        ),
        (
            ProofCheckError::RupCheckFailed {
                step: 2,
                clause: vec![Lit(1), Lit(-2)],
            },
            "RUP verification failed at DRAT step 2 for clause [1, -2]",
        ),
        (
            ProofCheckError::MissingEmptyClause,
            "DRAT proof did not derive the empty clause",
        ),
        (
            ProofCheckError::ResourceLimitExceeded {
                kind: "steps",
                limit: 3,
            },
            "proof checker steps limit exceeded (3)",
        ),
    ];
    for (err, text) in cases {
        assert_eq!(err.to_string(), text);
    }
}

#[test]
fn dimacs_parse_errors_name_the_line_and_the_problem() {
    use fission_solver::cnf::parse_dimacs_cnf;
    let err = |text: &str| parse_dimacs_cnf(text).unwrap_err();
    assert_eq!(
        err("c x\n\np cnf 2 1\n1 3 0\n"),
        "line 4: literal 3 exceeds declared num_vars 2"
    );
    for header in ["p cnf 2", "p dnf 2 1", "pcnf 2 1 0", "p cnf 2 1 9"] {
        assert_eq!(
            err(&format!("{header}\n1 0\n")),
            format!("line 1: malformed problem header `{header}`")
        );
    }
    assert_eq!(
        err("p cnf 1 1\n1\n"),
        "unterminated trailing clause without `0`"
    );
    assert_eq!(
        err("1 0\np cnf 1 1\n"),
        "line 1: clause data before `p cnf` header"
    );
    let (vars, clauses) = parse_dimacs_cnf("c a comment\np cnf 2 2\n1 -2 0\n  2 0\n").unwrap();
    assert_eq!(vars, 2);
    assert_eq!(
        clauses,
        [Clause(vec![Lit(1), Lit(-2)]), Clause(vec![Lit(2)])]
    );
}

#[test]
fn smtlib_errors_read_as_what_went_wrong() {
    use fission_solver::smtlib::{SmtLibError, Unsupported};
    assert_eq!(
        Unsupported("x".into()).to_string(),
        "not expressible in QF_BV here: x"
    );
    assert_eq!(
        SmtLibError::Unsupported("y".into()).to_string(),
        "not expressible in QF_BV here: y"
    );
    let invalid = SmtLibError::Invalid(
        fission_solver::validate::ValidationError::InvalidAssertionSort {
            sort: fission_solver::Sort::BitVector(8),
        },
    );
    assert!(
        invalid
            .to_string()
            .starts_with("invalid formula for SMT-LIB export: "),
        "{invalid}"
    );
}
