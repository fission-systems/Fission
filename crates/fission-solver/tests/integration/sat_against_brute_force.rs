//! `SatSolver` against enumeration.
//!
//! Every answer is checked: a `true` by evaluating each clause under the
//! model the solver reports, a `false` by trying every assignment. The
//! instances are random 3-CNF near the satisfiability threshold, so most of
//! them need conflicts, learned clauses, backjumps and -- with a restart unit
//! of one -- restarts, which is where a wrong watch or a lost propagation
//! shows up as a model that breaks a clause.

use fission_solver::cnf::Lit;
use fission_solver::sat::{LBool, SatSolver};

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

fn satisfiable(n: u32, clauses: &[Vec<i32>], assumptions: &[i32]) -> bool {
    (0..1u32 << n).any(|bits| {
        let holds = |l: i32| ((bits >> (l.unsigned_abs() - 1)) & 1 == 1) == (l > 0);
        assumptions.iter().all(|&l| holds(l)) && clauses.iter().all(|c| c.iter().any(|&l| holds(l)))
    })
}

fn check(
    case: usize,
    n: u32,
    clauses: &[Vec<i32>],
    assumptions: &[i32],
    restart_unit: Option<u64>,
) -> bool {
    let mut sat = SatSolver::new();
    sat.set_restart_unit(restart_unit);
    let mut consistent = true;
    for c in clauses {
        consistent &= sat.add_clause(c.iter().map(|&l| Lit(l)).collect());
    }
    let lits: Vec<Lit> = assumptions.iter().map(|&l| Lit(l)).collect();
    let got = consistent && sat.solve_limited(None, &lits).expect("no conflict budget");
    let want = satisfiable(n, clauses, assumptions);
    assert_eq!(got, want, "case {case}: {clauses:?} under {assumptions:?}");
    if got {
        let value = |l: i32| match sat.get_var_value(l.unsigned_abs()) {
            LBool::True => l > 0,
            LBool::False => l < 0,
            LBool::Undef => panic!(
                "case {case}: variable {} unassigned in a model",
                l.unsigned_abs()
            ),
        };
        for c in clauses {
            assert!(
                c.iter().any(|&l| value(l)),
                "case {case}: the model breaks {c:?}"
            );
        }
        for &a in assumptions {
            assert!(value(a), "case {case}: the model breaks assumption {a}");
        }
    }
    got
}

#[test]
fn the_sat_solver_agrees_with_enumeration() {
    let mut rng = Rng(0x5A7_B2C7_E000_0001);
    let (mut sat_count, mut unsat_count) = (0, 0);
    for case in 0..1500 {
        let n = 6 + rng.below(9) as u32;
        // About 4.3 clauses per variable: either answer is common.
        let m = (f64::from(n) * (3.6 + rng.below(14) as f64 / 10.0)) as usize;
        let clauses: Vec<Vec<i32>> = (0..m)
            .map(|_| {
                (0..3)
                    .map(|_| {
                        let v = 1 + rng.below(u64::from(n)) as i32;
                        if rng.below(2) == 0 {
                            v
                        } else {
                            -v
                        }
                    })
                    .collect()
            })
            .collect();
        let assumptions: Vec<i32> = (0..rng.below(3))
            .map(|_| {
                let v = 1 + rng.below(u64::from(n)) as i32;
                if rng.below(2) == 0 {
                    v
                } else {
                    -v
                }
            })
            .collect();
        let unit = [None, Some(1), Some(2), Some(100)][rng.below(4) as usize];
        if check(case, n, &clauses, &assumptions, unit) {
            sat_count += 1;
        } else {
            unsat_count += 1;
        }
    }
    assert!(
        sat_count > 300 && unsat_count > 300,
        "{sat_count} sat, {unsat_count} unsat"
    );
}
