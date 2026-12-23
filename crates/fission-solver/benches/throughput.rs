//! Microbenchmarks for `fission-solver` validation, preprocessing, AIG
//! lowering, CDCL and SMT-LIB printing/parsing on small synthetic queries
//! (zero external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-solver --bench throughput`

use fission_solver::aig::AigManager;
use fission_solver::cnf::Lit;
use fission_solver::preprocess::preprocess_bv_assertions;
use fission_solver::sat::SatSolver;
use fission_solver::smtlib::{parse_script, script_checked};
use fission_solver::validate::validate_assertions;
use fission_solver::{SatResult, Solver, SymExpr};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards its arguments unchanged to `System` and returns its result. The
// only addition is atomic counter updates, which neither allocate nor unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: `layout` is the caller's, passed on unchanged. `GlobalAlloc::alloc`'s caller
        // already guarantees the non-zero size that `System.alloc` requires.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which only
        // forwards to `System`, so they are valid for `System.dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged: `ptr` came
        // from this allocator (that is, from `System`) with `layout`, and `GlobalAlloc::realloc`'s
        // caller guarantees `new_size` is non-zero and does not overflow when rounded up to
        // `layout`'s alignment.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    for _ in 0..iters.min(50) {
        f();
    }
    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
    }
    let total = total_start.elapsed();
    samples_ns.sort_unstable();
    let min_ns = samples_ns[0];
    let p50_ns = samples_ns[samples_ns.len() / 2];
    let p95_ns = samples_ns[(samples_ns.len() * 95) / 100];
    let mean_ns = total.as_nanos() / iters as u128;
    let ops_per_sec = (iters as f64) / total.as_secs_f64();
    println!(
        "{name:<36} iters={iters:<6} mean={mean_ns:>7}ns  p50={p50_ns:>7}ns  p95={p95_ns:>7}ns  min={min_ns:>7}ns  ({ops_per_sec:>10.1} ops/s)"
    );
}

fn measure_alloc(name: &str, iters: usize, mut f: impl FnMut()) {
    for _ in 0..iters.min(20) {
        f();
    }
    let mut calls = 0u128;
    let mut bytes = 0u128;
    let mut deallocs = 0u128;
    for _ in 0..iters {
        let c0 = ALLOC_CALLS.load(Ordering::Relaxed);
        let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
        let d0 = DEALLOC_CALLS.load(Ordering::Relaxed);
        f();
        black_box(());
        calls += ALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(c0) as u128;
        bytes += ALLOC_BYTES.load(Ordering::Relaxed).saturating_sub(b0) as u128;
        deallocs += DEALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(d0) as u128;
    }
    println!(
        "{name:<36} iters={iters:<6} allocs/op={:>8.2}  bytes/op={:>10.1}  deallocs/op={:>8.2}",
        calls as f64 / iters as f64,
        bytes as f64 / iters as f64,
        deallocs as f64 / iters as f64
    );
}

fn term_chain(terms: usize) -> SymExpr {
    let mut expr = SymExpr::new_var("term_0", 16);
    for index in 1..terms {
        let next = SymExpr::new_var(&format!("term_{index}"), 16);
        expr = if index % 2 == 0 {
            SymExpr::new_add(expr, next)
        } else {
            SymExpr::new_xor(expr, next)
        };
    }
    SymExpr::new_eq(expr, SymExpr::new_const(0x1234, 16))
}

fn main() {
    // Preprocessing fixture: pins x = 3 and y = 2, then asks x * y == 6.
    let x = SymExpr::new_var("x", 32);
    let y = SymExpr::new_var("y", 32);
    let pinned = vec![
        SymExpr::new_eq(x.clone(), SymExpr::new_const(3, 32)),
        SymExpr::new_eq(y.clone(), SymExpr::new_const(2, 32)),
        SymExpr::new_eq(
            fission_solver::SymExpr::Mul(Box::new(x.clone()), Box::new(y.clone())),
            SymExpr::new_const(6, 32),
        ),
    ];

    // A small satisfiable 8-bit query: x != y && x + y == 42.
    let a = SymExpr::new_var("a", 8);
    let b = SymExpr::new_var("b", 8);
    let sat_query = vec![
        SymExpr::new_neq(a.clone(), b.clone()),
        SymExpr::new_eq(
            SymExpr::new_add(a.clone(), b.clone()),
            SymExpr::new_const(42, 8),
        ),
    ];

    // A small unsatisfiable 8-bit query: a + 1 == a.
    let one = SymExpr::new_const(1, 8);
    let unsat_query = vec![SymExpr::new_eq(SymExpr::new_add(a.clone(), one), a.clone())];

    // A wider arithmetic expression for AIG lowering.
    let w = SymExpr::new_var("w", 16);
    let z = SymExpr::new_var("z", 16);
    let widened = SymExpr::new_eq(
        SymExpr::new_add(
            SymExpr::new_xor(w.clone(), z.clone()),
            SymExpr::new_const(0x5a5a, 16),
        ),
        SymExpr::new_const(0x1234, 16),
    );

    let script = script_checked(&sat_query).expect("query prints as SMT-LIB");
    assert!(!script.is_empty());
    let _ = parse_script(&script).expect("printed script parses back");

    let _checked = validate_assertions(&sat_query).expect("query validates");

    measure("validate_assertions_small", 20_000, || {
        let validated = validate_assertions(black_box(&sat_query)).expect("query validates");
        black_box(validated.vars.len());
    });
    measure("validate_assertions_pinned", 20_000, || {
        let validated = validate_assertions(black_box(&pinned)).expect("query validates");
        black_box(validated.vars.len());
    });

    measure("preprocess_pins_3_assertions", 5_000, || {
        let prepared = preprocess_bv_assertions(black_box(&pinned)).expect("query preprocesses");
        black_box((prepared.pins, prepared.substitutions));
    });

    measure("aig_lower_16bit_expr", 5_000, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(black_box(&widened));
        black_box((bits.len(), aig.node_count(), aig.unsupported().len()));
    });

    measure("smtlib_script_checked", 5_000, || {
        black_box(
            script_checked(black_box(&sat_query))
                .expect("query prints as SMT-LIB")
                .len(),
        );
    });

    measure("smtlib_parse_script", 5_000, || {
        let parsed = parse_script(black_box(&script)).expect("printed script parses back");
        black_box(parsed.assertions.len());
    });

    measure("solver_check_sat_sat_8bit", 500, || {
        let mut solver = Solver::new();
        for assertion in &sat_query {
            solver.assert(assertion.clone());
        }
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box(verdict);
    });

    measure("solver_check_sat_unsat_8bit", 500, || {
        let mut solver = Solver::new();
        for assertion in &unsat_query {
            solver.assert(assertion.clone());
        }
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Unsat);
        black_box(verdict);
    });

    // Thirty repeated checks of one nontrivial query: the incremental runner
    // reuses the solver when the assertion list extends, so this tracks the
    // cost of keeping lowered clauses warm across check-sat commands.
    let mut incremental_script = String::from(
        "(declare-const x (_ BitVec 16))(declare-const y (_ BitVec 16))
         (assert (bvult x #x1000))
         (assert (= (bvadd x y) #x1234))
         (assert (distinct x y))\n",
    );
    for _ in 0..30 {
        incremental_script.push_str("(check-sat)\n");
    }
    measure("smtlib_run_script_incremental_30_checks", 20, || {
        let out = fission_solver::smtlib::run_script(black_box(&incremental_script))
            .expect("the incremental script runs");
        assert!(out.iter().all(|line| line == "sat"));
        black_box(out.len());
    });

    // A raw word-level formula whose constant-condition ite has a large dead
    // branch; word-level simplification should lower only the live branch.
    let sx = SymExpr::new_var("sx", 8);
    let sy = SymExpr::new_var("sy", 8);
    let live = SymExpr::Eq(
        Box::new(SymExpr::Add(
            Box::new(sx.clone()),
            Box::new(SymExpr::new_const(1, 8)),
        )),
        Box::new(SymExpr::new_const(3, 8)),
    );
    let mut dead = sy.clone();
    for i in 0..32 {
        dead = SymExpr::Xor(
            Box::new(SymExpr::Add(
                Box::new(dead),
                Box::new(SymExpr::new_const(i, 8)),
            )),
            Box::new(sx.clone()),
        );
    }
    let dead = SymExpr::Eq(Box::new(dead), Box::new(SymExpr::new_const(7, 8)));
    let simplifiable = SymExpr::Ite {
        cond: Box::new(SymExpr::Const { val: 1, size: 1 }),
        t: Box::new(live),
        f: Box::new(dead),
    };
    measure("solver_check_sat_simplifiable_8bit", 500, || {
        let mut solver = Solver::new();
        solver.assert(simplifiable.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });

    // Re-lowering the same formula on one persistent backend hits the
    // expression DAG's cached canonical aliases instead of re-running rules.
    let mut cached_bv = fission_solver::theory::bitvector::BvTheorySolver::new();
    let mut cached_sat = SatSolver::new();
    let _ = cached_bv.lower_to_literal(black_box(&simplifiable), &mut cached_sat);
    measure("bv_lower_cached_simplifiable_8bit", 5_000, || {
        let lowered = cached_bv.lower_to_literal(black_box(&simplifiable), &mut cached_sat);
        black_box(lowered);
    });

    // Known-bits A/B on a query whose Ite condition is impossible from the
    // AND mask alone: with analysis the Ite selects the multiply arm before
    // AIG lowering; without it the add arm and mux are built too.
    let kbx = SymExpr::new_var("kbx", 8);
    let kby = SymExpr::new_var("kby", 8);
    let kb_ite = SymExpr::Ite {
        cond: Box::new(SymExpr::Eq(
            Box::new(SymExpr::And(
                Box::new(kbx.clone()),
                Box::new(SymExpr::new_const(0x0f, 8)),
            )),
            Box::new(SymExpr::new_const(0x80, 8)),
        )),
        t: Box::new(SymExpr::Add(Box::new(kbx.clone()), Box::new(kby.clone()))),
        f: Box::new(SymExpr::Mul(Box::new(kbx.clone()), Box::new(kby.clone()))),
    };
    let kb_query = SymExpr::Eq(Box::new(kb_ite), Box::new(SymExpr::new_const(42, 8)));
    measure("known_bits_on_solver_8bit", 100, || {
        let mut solver = Solver::new();
        solver.assert(kb_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("known_bits_off_solver_8bit", 100, || {
        let mut solver = Solver::with_known_bits_enabled(false);
        solver.assert(kb_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });

    // Range A/B: Neq is provably true only from the wrapped range of
    // (or(x, 250) + 5), so the Ite collapses to the multiply arm when range
    // analysis is enabled.
    let rgx = SymExpr::new_var("rgx", 8);
    let rgy = SymExpr::new_var("rgy", 8);
    let range_condition = SymExpr::Neq(
        Box::new(SymExpr::Add(
            Box::new(SymExpr::Or(
                Box::new(rgx.clone()),
                Box::new(SymExpr::new_const(250, 8)),
            )),
            Box::new(SymExpr::new_const(5, 8)),
        )),
        Box::new(SymExpr::new_const(5, 8)),
    );
    let range_query = SymExpr::Eq(
        Box::new(SymExpr::Ite {
            cond: Box::new(range_condition),
            t: Box::new(SymExpr::Mul(Box::new(rgx.clone()), Box::new(rgy.clone()))),
            f: Box::new(SymExpr::Add(Box::new(rgx), Box::new(rgy))),
        }),
        Box::new(SymExpr::new_const(42, 8)),
    );
    measure("range_on_solver_8bit", 100, || {
        let mut solver = Solver::with_abstract_analysis(true, true);
        solver.assert(range_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("range_off_solver_8bit", 100, || {
        let mut solver = Solver::with_abstract_analysis(true, false);
        solver.assert(range_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });

    // Adaptive lowering A/B: multiply by 255 modulo 2^16. The affine pilot
    // still scales by 255 with eight shift-add partials when adaptive lowering
    // is off; adaptive lowering strength-reduces it to one subtracter.
    let adx = SymExpr::new_var("adx", 16);
    let ady = SymExpr::new_var("ady", 16);
    let ad_lower_query = SymExpr::Eq(
        Box::new(SymExpr::Mul(
            Box::new(adx.clone()),
            Box::new(SymExpr::new_const(255, 16)),
        )),
        Box::new(ady),
    );
    let ad_solver_query = SymExpr::Eq(
        Box::new(SymExpr::Mul(
            Box::new(adx),
            Box::new(SymExpr::new_const(255, 16)),
        )),
        Box::new(SymExpr::new_const(42, 16)),
    );
    measure("adaptive_lowering_on_16bit", 200, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&ad_lower_query);
        assert_eq!(bits.len(), 1);
        black_box((
            bits,
            aig.node_count(),
            aig.lowering_stats().adaptive_lowering_hits,
        ));
    });
    measure("adaptive_lowering_off_16bit", 200, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&ad_lower_query);
        assert_eq!(bits.len(), 1);
        black_box((
            bits,
            aig.node_count(),
            aig.lowering_stats().adaptive_lowering_hits,
        ));
    });
    measure_alloc("adaptive_lowering_on_alloc", 200, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&ad_lower_query);
        black_box((bits, aig.node_count()));
    });
    measure_alloc("adaptive_lowering_off_alloc", 200, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&ad_lower_query);
        black_box((bits, aig.node_count()));
    });
    measure("adaptive_solver_on_16bit", 100, || {
        let mut solver = Solver::new();
        solver.assert(ad_solver_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("adaptive_solver_off_16bit", 100, || {
        let mut solver = Solver::with_adaptive_lowering_enabled(false);
        solver.assert(ad_solver_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });

    // Adaptive P1: constant-divisor division lowers the restoring divider to
    // the divisor's effective remainder width; demand-driven lowering builds
    // only the extracted low byte of an addition.
    let ddx = SymExpr::new_var("ddx", 16);
    let ddy = SymExpr::new_var("ddy", 16);
    let division_lower_query = SymExpr::Eq(
        Box::new(SymExpr::Udiv(
            Box::new(ddx.clone()),
            Box::new(SymExpr::new_const(10, 16)),
        )),
        Box::new(ddy),
    );
    let division_solver_query = SymExpr::Eq(
        Box::new(SymExpr::Udiv(
            Box::new(ddx),
            Box::new(SymExpr::new_const(10, 16)),
        )),
        Box::new(SymExpr::new_const(42, 16)),
    );
    let dmx = SymExpr::new_var("dmx", 16);
    let dmy = SymExpr::new_var("dmy", 16);
    let demand_query = SymExpr::Eq(
        Box::new(SymExpr::Extract {
            expr: Box::new(SymExpr::Add(Box::new(dmx), Box::new(dmy))),
            lsb: 0,
            size: 8,
        }),
        Box::new(SymExpr::new_const(42, 8)),
    );
    let rmx = SymExpr::new_var("rmx", 32);
    let rmy = SymExpr::new_var("rmy", 32);
    let range_mul_query = SymExpr::Mul(
        Box::new(SymExpr::And(
            Box::new(rmx),
            Box::new(SymExpr::new_const(0xff, 32)),
        )),
        Box::new(SymExpr::And(
            Box::new(rmy),
            Box::new(SymExpr::new_const(0xff, 32)),
        )),
    );
    measure("p1_range_mul_on_32bit", 100, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&range_mul_query);
        assert_eq!(bits.len(), 32);
        black_box((
            bits,
            aig.node_count(),
            aig.lowering_stats().skipped_partial_products,
        ));
    });
    measure("p1_range_mul_off_32bit", 100, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&range_mul_query);
        assert_eq!(bits.len(), 32);
        black_box((bits, aig.node_count()));
    });
    measure("p1_division_on_16bit", 100, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&division_lower_query);
        assert_eq!(bits.len(), 1);
        black_box((
            bits,
            aig.node_count(),
            aig.lowering_stats().constant_divisions,
        ));
    });
    measure("p1_division_off_16bit", 100, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&division_lower_query);
        assert_eq!(bits.len(), 1);
        black_box((
            bits,
            aig.node_count(),
            aig.lowering_stats().constant_divisions,
        ));
    });
    measure_alloc("p1_division_on_alloc", 100, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&division_lower_query);
        black_box((bits, aig.node_count()));
    });
    measure_alloc("p1_division_off_alloc", 100, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&division_lower_query);
        black_box((bits, aig.node_count()));
    });
    measure("p1_division_solver_on_16bit", 50, || {
        let mut solver = Solver::new();
        solver.assert(division_solver_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("p1_division_solver_off_16bit", 50, || {
        let mut solver = Solver::with_adaptive_lowering_enabled(false);
        solver.assert(division_solver_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("p1_demand_on_16bit", 200, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&demand_query);
        assert_eq!(bits.len(), 1);
        black_box((
            bits,
            aig.node_count(),
            aig.lowering_stats().partial_lowerings,
        ));
    });
    measure("p1_demand_off_16bit", 200, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&demand_query);
        assert_eq!(bits.len(), 1);
        black_box((bits, aig.node_count()));
    });
    measure_alloc("p1_demand_on_alloc", 200, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&demand_query);
        black_box((bits, aig.node_count()));
    });
    measure_alloc("p1_demand_off_alloc", 200, || {
        let mut aig = AigManager::new();
        assert!(aig.set_adaptive_lowering_enabled(false));
        let bits = aig.lower_expr(&demand_query);
        black_box((bits, aig.node_count()));
    });
    measure("p1_demand_solver_on_16bit", 100, || {
        let mut solver = Solver::new();
        solver.assert(demand_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("p1_demand_solver_off_16bit", 100, || {
        let mut solver = Solver::with_adaptive_lowering_enabled(false);
        solver.assert(demand_query.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });

    // Word-level equation solving: normalize/solve modular linear equations
    // before bit-blasting (odd inverse, gcd low-bit solution, multi-variable
    // elimination) instead of lowering the multiplication/subtraction circuit.
    let eqx = SymExpr::new_var("eqx", 32);
    let eqy = SymExpr::new_var("eqy", 32);
    let eq_odd = SymExpr::Eq(
        Box::new(SymExpr::Mul(
            Box::new(SymExpr::new_const(3, 32)),
            Box::new(eqx.clone()),
        )),
        Box::new(SymExpr::new_const(15, 32)),
    );
    let eq_even = SymExpr::Eq(
        Box::new(SymExpr::Mul(
            Box::new(SymExpr::new_const(2, 32)),
            Box::new(eqx.clone()),
        )),
        Box::new(SymExpr::new_const(6, 32)),
    );
    let eq_system = [
        SymExpr::Eq(
            Box::new(SymExpr::Add(Box::new(eqx.clone()), Box::new(eqy.clone()))),
            Box::new(SymExpr::new_const(7, 32)),
        ),
        SymExpr::Eq(
            Box::new(SymExpr::Add(
                Box::new(SymExpr::Mul(
                    Box::new(SymExpr::new_const(2, 32)),
                    Box::new(eqx),
                )),
                Box::new(eqy),
            )),
            Box::new(SymExpr::new_const(9, 32)),
        ),
    ];
    measure("equation_odd_on_solver_32bit", 100, || {
        let mut solver = Solver::new();
        solver.assert(eq_odd.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((
            verdict,
            solver.bv_theory().aig.node_count(),
            solver.equation_stats().equations_normalized,
        ));
    });
    measure("equation_odd_off_solver_32bit", 100, || {
        let mut solver = Solver::with_equation_solving_enabled(false);
        solver.assert(eq_odd.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("equation_even_on_solver_32bit", 100, || {
        let mut solver = Solver::new();
        solver.assert(eq_even.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((
            verdict,
            solver.bv_theory().aig.node_count(),
            solver.equation_stats().equations_normalized,
        ));
    });
    measure("equation_even_off_solver_32bit", 100, || {
        let mut solver = Solver::with_equation_solving_enabled(false);
        solver.assert(eq_even.clone());
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });
    measure("equation_system_on_solver_32bit", 100, || {
        let mut solver = Solver::new();
        for assertion in &eq_system {
            solver.assert(assertion.clone());
        }
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((
            verdict,
            solver.bv_theory().aig.node_count(),
            solver.equation_stats().solved_variables,
        ));
    });
    measure("equation_system_off_solver_32bit", 100, || {
        let mut solver = Solver::with_equation_solving_enabled(false);
        for assertion in &eq_system {
            solver.assert(assertion.clone());
        }
        let verdict = solver.check_sat().expect("query solves");
        assert_eq!(verdict, SatResult::Sat);
        black_box((verdict, solver.bv_theory().aig.node_count()));
    });

    // A tiny direct CDCL problem: 8 variables, a satisfiable chain of binary
    // clauses plus a 3-clause contradiction only when the last unit is added.
    let clauses: Vec<Vec<Lit>> = vec![
        vec![Lit::new(1, false), Lit::new(2, false)],
        vec![Lit::new(1, true), Lit::new(3, false)],
        vec![Lit::new(2, true), Lit::new(4, false)],
        vec![Lit::new(3, true), Lit::new(5, false)],
        vec![Lit::new(4, true), Lit::new(5, true)],
        vec![Lit::new(6, false), Lit::new(7, false), Lit::new(8, false)],
        vec![Lit::new(6, false), Lit::new(7, false), Lit::new(8, true)],
        vec![Lit::new(6, false), Lit::new(7, true), Lit::new(8, false)],
        vec![Lit::new(6, false), Lit::new(7, true), Lit::new(8, true)],
        vec![Lit::new(6, true), Lit::new(7, false), Lit::new(8, false)],
        vec![Lit::new(6, true), Lit::new(7, false), Lit::new(8, true)],
        vec![Lit::new(6, true), Lit::new(7, true), Lit::new(8, false)],
        vec![Lit::new(6, true), Lit::new(7, true), Lit::new(8, true)],
    ];
    measure("sat_solver_solve_small", 2_000, || {
        let mut solver = SatSolver::new();
        for clause in &clauses {
            solver.add_clause(clause.clone());
        }
        black_box(solver.solve());
    });

    for (width, iters) in [(4u32, 2_000usize), (8, 500), (16, 100)] {
        let left = SymExpr::new_var("left", width);
        let right = SymExpr::new_var("right", width);
        let target = if width <= 4 { 9 } else { 42 };
        let query = vec![
            SymExpr::new_neq(left.clone(), right.clone()),
            SymExpr::new_eq(
                SymExpr::new_add(left, right),
                SymExpr::new_const(target, width),
            ),
        ];
        let name = format!("scaling_solver_check_sat_bitwidth_n{width}");
        measure(&name, iters, || {
            let mut solver = Solver::new();
            for assertion in &query {
                solver.assert(assertion.clone());
            }
            let verdict = solver.check_sat().expect("query solves");
            assert_eq!(verdict, SatResult::Sat);
            black_box(verdict);
        });
    }

    for (terms, iters) in [(4usize, 5_000usize), (16, 2_000), (64, 500)] {
        let query = term_chain(terms);
        let name = format!("scaling_aig_lower_terms_n{terms}");
        measure(&name, iters, || {
            let mut aig = AigManager::new();
            let bits = aig.lower_expr(black_box(&query));
            black_box((bits.len(), aig.node_count(), aig.unsupported().len()));
        });
    }

    measure_alloc("alloc_validate_assertions_small", 5_000, || {
        black_box(validate_assertions(black_box(&sat_query)).expect("query validates"));
    });
    measure_alloc("alloc_preprocess_pins_3_assertions", 2_000, || {
        black_box(preprocess_bv_assertions(black_box(&pinned)).expect("query preprocesses"));
    });
    measure_alloc("alloc_aig_lower_16bit_expr", 1_000, || {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(black_box(&widened));
        black_box((bits.len(), aig.node_count(), aig.unsupported().len()));
    });
    measure_alloc("alloc_smtlib_script_checked", 2_000, || {
        black_box(script_checked(black_box(&sat_query)).expect("query prints as SMT-LIB"));
    });
    measure_alloc("alloc_solver_check_sat_sat_8bit", 100, || {
        let mut solver = Solver::new();
        for assertion in &sat_query {
            solver.assert(assertion.clone());
        }
        black_box(solver.check_sat().expect("query solves"));
    });
}
