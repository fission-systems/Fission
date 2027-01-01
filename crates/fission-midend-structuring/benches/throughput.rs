//! Microbenchmarks for `fission-midend-structuring` CFG analysis, boolean
//! queries and FCS planning on small synthetic graphs and formulas, and of FCS
//! emission and checking on large ones (zero external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-midend-structuring --bench throughput`

use fission_midend_core::ir::{NirType, StmtOrigin};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp};
use fission_midend_structuring::bdd::GuardBdds;
use fission_midend_structuring::boolean;
use fission_midend_structuring::cfg_analysis::DominanceFrontier;
use fission_midend_structuring::cfg_analysis::util::{
    compute_rpo, cooper_intersect, reachable_from, reverse_reachable_from,
};
use fission_midend_structuring::fcs::check_view::check_view;
use fission_midend_structuring::fcs::dispatch::{Original, Widths};
use fission_midend_structuring::fcs::planner::{self, Nodes};
use fission_midend_structuring::fcs::seed::all_gotos;
use fission_midend_structuring::fcs::view::{EdgeReturns, HostTables, HostTerm, rewrite};
use fission_midend_structuring::fcs::{
    CaseTable, Cfg, Config, Outcome, Tables, Term, check, materialize, plan,
};
use fission_midend_structuring::{CfgAnalysis, CfgFactCache, DomTree, PostDomTree};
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

fn synthetic_cfg(n: usize) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let mut successors = vec![Vec::new(); n];
    for (i, succ) in successors.iter_mut().enumerate() {
        if i % 11 == 10 && i >= 4 && i + 1 < n {
            // Small loop back edge.
            *succ = vec![i + 1, i - 4];
        } else if i % 6 == 0 && i + 2 < n {
            // Forward branch that skips one block and rejoins.
            *succ = vec![i + 1, i + 2];
        } else if i + 1 < n {
            *succ = vec![i + 1];
        }
    }
    let mut predecessors = vec![Vec::new(); n];
    for (src, succs) in successors.iter().enumerate() {
        for &dst in succs {
            predecessors[dst].push(src);
        }
    }
    (successors, predecessors)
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

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn and(a: PreHirExpr, b: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(a),
        rhs: Box::new(b),
        ty: NirType::Bool,
    }
}

fn or(a: PreHirExpr, b: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(a),
        rhs: Box::new(b),
        ty: NirType::Bool,
    }
}

fn not(a: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: Box::new(a),
        ty: NirType::Bool,
    }
}

fn chain_formula(atoms: usize) -> PreHirExpr {
    let mut expr = var("a0");
    for index in 1..atoms {
        let atom = var(&format!("a{index}"));
        expr = if index % 2 == 0 {
            and(expr, atom)
        } else {
            or(expr, atom)
        };
    }
    expr
}

/// `if`/`else` after `if`/`else`, each joining before the next.
fn diamonds(n: usize) -> Vec<Term> {
    let last = n - 1;
    (0..n)
        .map(|b| match (last - b, b % 3) {
            (0, _) => Term::Ret,
            (1 | 2, 0) => Term::Br(b + 1),
            (_, 0) => Term::Cond(b + 1, b + 2),
            (_, 1) => Term::Br((b + 2).min(last)),
            _ => Term::Br(b + 1),
        })
        .collect()
}

/// Tests that all leave for one block, as a short-circuit condition does.
fn ladder(n: usize) -> Vec<Term> {
    let last = n - 1;
    (0..n)
        .map(|b| match last - b {
            0 | 1 => Term::Ret,
            2 => Term::Br(b + 1),
            _ => Term::Cond(b + 1, last),
        })
        .collect()
}

/// A `switch` whose arms meet in the last block.
fn dispatch(n: usize) -> Vec<Term> {
    let last = n - 1;
    (0..n)
        .map(|b| match b {
            0 => Term::switch(1..last),
            _ if b == last => Term::Ret,
            _ => Term::Br(last),
        })
        .collect()
}

/// Every test skips one block, so no arm is a region of its own.
fn crossing(n: usize) -> Vec<Term> {
    let last = n - 1;
    (0..n)
        .map(|b| match last - b {
            0 => Term::Ret,
            1 => Term::Br(last),
            _ => Term::Cond(b + 1, b + 2),
        })
        .collect()
}

/// The exhaustive planner alone (Exact, with a budget), which the one-pass
/// planner is measured against.
/// `work` and the outcome are part of the line: they must not move when only
/// the speed does.
fn fcs_planning() {
    type Shape = (&'static str, fn(usize) -> Vec<Term>);
    let shapes: [Shape; 4] = [
        ("diamonds", diamonds),
        ("ladder", ladder),
        ("dispatch", dispatch),
        ("crossing", crossing),
    ];
    let config = Config {
        exact_budget: Some(200_000),
        ..Config::default()
    };
    for (shape, terms) in shapes {
        for n in [4usize, 6, 8, 10, 12] {
            let cfg = Cfg::new(terms(n)).expect("an admitted graph");
            let start = Instant::now();
            let ended = match plan(&cfg, &config) {
                Outcome::Closed(p) => format!("cost={:?} work={}", p.cost.lex(), p.work),
                Outcome::Inconclusive { work } => format!("no plan, work={work}"),
                Outcome::Declined(why) => format!("declined: {why:?}"),
            };
            let once = start.elapsed().as_nanos().max(1);
            println!("fcs_plan_{shape}_n{n}: {ended}");
            let iters = (100_000_000 / once).clamp(3, 2_000) as usize;
            measure(&format!("fcs_plan_{shape}_n{n}"), iters, || {
                black_box(plan(black_box(&cfg), black_box(&config)));
            });
            measure_alloc(&format!("alloc_fcs_plan_{shape}_n{n}"), 1, || {
                black_box(plan(black_box(&cfg), black_box(&config)));
            });
        }
    }
}

/// One `switch` with `arms` arms, each a `return`.
fn wide_switch(arms: usize) -> Vec<Term> {
    let returns = (1..=arms).map(|_| Term::Ret);
    std::iter::once(Term::switch(1..=arms))
        .chain(returns)
        .collect()
}

/// About a tenth of a second of `f`, by what one run takes.
fn measure_for_a_while(name: &str, mut f: impl FnMut()) {
    let start = Instant::now();
    f();
    let once = start.elapsed().as_nanos().max(1);
    let iters = (100_000_000 / once).clamp(20, 2_000) as usize;
    measure(name, iters, f);
}

/// The table of `cfg`, each target of a `switch` having one value.
fn numbered_tables(cfg: &Cfg) -> Tables<usize, usize> {
    let cases = |b| match cfg.term(b) {
        Term::Switch(to) => {
            let values = (0..).zip(to.iter().copied()).collect();
            Some(CaseTable::new(values, None))
        }
        _ => None,
    };
    Tables {
        bodies: (0..cfg.n()).collect(),
        terms: (0..cfg.n()).map(Some).collect(),
        cases: (0..cfg.n()).map(cases).collect(),
        empty: vec![false; cfg.n()],
        can_leave: vec![false; cfg.n()],
    }
}

/// A host's table of a `cfg` without a `switch`. No block prints anything, and
/// each test reads a variable of its own.
fn host_tables(cfg: &Cfg) -> HostTables {
    let term = |b| match cfg.term(b) {
        Term::Cond(..) => Some(HostTerm::Cond(var(&format!("t{b}")), StmtOrigin::NONE)),
        Term::Ret => Some(HostTerm::Ret(None, StmtOrigin::NONE)),
        _ => None,
    };
    HostTables {
        bodies: vec![Vec::new(); cfg.n()],
        terms: (0..cfg.n()).map(term).collect(),
        cases: vec![None; cfg.n()],
        empty: vec![true; cfg.n()],
        can_leave: (0..cfg.n()).map(|b| cfg.term(b) == Term::Ret).collect(),
    }
}

/// FCS emission and its two checkers. Twice the graph is to cost about twice
/// the time.
fn fcs_checking() {
    type Shape = (&'static str, fn(usize) -> Vec<Term>);
    let shapes: [Shape; 2] = [("jumps", diamonds), ("switch", wide_switch)];
    let sizes = [512usize, 1_024, 2_048, 4_096];
    for (shape, terms) in shapes {
        for n in sizes {
            let cfg = Cfg::new(terms(n)).expect("an admitted graph");
            let (tables, cert) = (numbered_tables(&cfg), all_gotos(&cfg, cfg.n()));
            let stmts = materialize(&cfg, &cert, &tables).expect("emitted");
            assert_eq!(check(&cfg, &tables, &cert, &stmts), Ok(()));
            measure_for_a_while(&format!("fcs_emit_{shape}_n{n}"), || {
                let _ = black_box(materialize(black_box(&cfg), &cert, &tables));
            });
            measure_for_a_while(&format!("fcs_check_{shape}_n{n}"), || {
                let _ = black_box(check(black_box(&cfg), &tables, &cert, &stmts));
            });
        }
    }
    fcs_views(&sizes);
    let (own, widths) = (EdgeReturns::new(), Widths::from([("x".to_string(), 32)]));
    for n in sizes {
        let cfg = Cfg::new(diamonds(n)).expect("an admitted graph");
        let tables = host_tables(&cfg);
        let from = Original {
            cfg: &cfg,
            tables: &tables,
            own: &own,
            computes_only: &vec![true; n],
            widths: &widths,
        };
        let view = rewrite(from).expect("a view");
        assert_eq!(view.blocks.len(), n);
        assert_eq!(check_view(from, &view), Ok(()));
        measure_for_a_while(&format!("fcs_check_view_n{n}"), || {
            let _ = black_box(check_view(black_box(from), &view));
        });
    }
}

/// `tests` of `x` and then `returns` blocks that return. Each test assigns a
/// variable that nothing reads.
fn deciding(tests: Vec<(PreHirBinaryOp, usize, Term)>, returns: usize) -> (Cfg, HostTables) {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let constant = |value: usize| PreHirExpr::Const(value as i64, u32_ty.clone());
    let ways = tests.iter().map(|(_, _, way)| way.clone());
    let ways = ways.chain((0..returns).map(|_| Term::Ret));
    let cfg = Cfg::whole(ways.collect(), vec![0]).expect("an admitted graph");
    let mut tables = host_tables(&cfg);
    for (b, (op, value, _)) in tests.into_iter().enumerate() {
        let test = PreHirExpr::Binary {
            op,
            lhs: Box::new(var("x")),
            rhs: Box::new(constant(value)),
            ty: NirType::Bool,
        };
        tables.terms[b] = Some(HostTerm::Cond(test, StmtOrigin::NONE));
        tables.bodies[b].push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(format!("t{b}")),
            rhs: constant(1),
            origin: StmtOrigin::NONE,
        });
        tables.empty[b] = false;
    }
    (cfg, tables)
}

/// `n` blocks: comparisons, each asked when the one before it said no, and
/// three `return`s. Block `b` asks `x op step * (b + 1)`.
fn comparisons(n: usize, op: PreHirBinaryOp, step: usize) -> (Cfg, HostTables) {
    let count = n - 3;
    let next = |b: usize| if b + 1 < count { b + 1 } else { n - 1 };
    let asked = |b: usize| (op, step * (b + 1), Term::Cond(count + b % 2, next(b)));
    deciding((0..count).map(asked).collect(), 3)
}

/// A balanced tree of `x < k` that tells `n` values apart, a power of two.
fn balanced(n: usize) -> (Cfg, HostTables) {
    let count = n - 1;
    let to = |b: usize| {
        if b < count {
            b
        } else {
            count + (b - count) % 2
        }
    };
    let asked = |b: usize| {
        let level = (b + 1).ilog2();
        let place = b + 1 - (1 << level);
        let middle = (2 * place + 1) * (n >> (level + 1));
        let way = Term::Cond(to(2 * b + 1), to(2 * b + 2));
        (PreHirBinaryOp::Lt, middle, way)
    };
    deciding((0..count).map(asked).collect(), 2)
}

/// `n` blocks: a loop of comparisons, each asked when the one before it said no
/// and the last going back to the first, and one `return`. The head also has an
/// `if` of copies, as a loop's back edge does.
fn looped(n: usize) -> (Cfg, HostTables) {
    let count = n - 1;
    let asked = |b: usize| {
        let way = Term::Cond(count, (b + 1) % count);
        (PreHirBinaryOp::Eq, 100_003 * (b + 1), way)
    };
    let (cfg, mut tables) = deciding((0..count).map(asked).collect(), 1);
    let copies = PreHirStmt::If {
        cond: var("x"),
        then_body: vec![tables.bodies[1][0].clone()].into(),
        else_body: Default::default(),
        origin: StmtOrigin::NONE,
    };
    tables.bodies[0].push(copies);
    (cfg, tables)
}

/// The view with its check, and without.
fn fcs_views(sizes: &[usize]) {
    use PreHirBinaryOp::{Eq, Lt};
    let (own, widths) = (EdgeReturns::new(), Widths::from([("x".to_string(), 32)]));
    let joined = |n| {
        let cfg = Cfg::new(diamonds(n)).expect("an admitted graph");
        let tables = host_tables(&cfg);
        (cfg, tables)
    };
    type Shape<'a> = (&'a str, &'a [usize], &'a dyn Fn(usize) -> (Cfg, HostTables));
    // The first two are one `switch`: the longest row that may be, half of it and
    // a quarter; and balanced trees. The rest is none at the first block: rows
    // that are too much work, of values next to each other, of values far apart
    // and of short ranges, a row of ranges too long to list, and a row that is a
    // loop.
    let shapes: [Shape; 8] = [
        ("row", &[93, 183, 364], &|n| comparisons(n, Eq, 100_003)),
        ("balanced", sizes, &balanced),
        ("diamonds", sizes, &joined),
        ("comparisons", sizes, &|n| comparisons(n, Eq, 1)),
        ("sparse", sizes, &|n| comparisons(n, Eq, 100_003)),
        ("short_ranges", sizes, &|n| comparisons(n, Lt, 5)),
        ("ranges", sizes, &|n| comparisons(n, Lt, 100_003)),
        ("looped", sizes, &looped),
    ];
    for (shape, sizes, function) in shapes {
        for &n in sizes {
            let (cfg, tables) = function(n);
            let from = Original {
                cfg: &cfg,
                tables: &tables,
                own: &own,
                computes_only: &vec![true; cfg.n()],
                widths: &widths,
            };
            let view = rewrite(from).expect("a view");
            assert_eq!(check_view(from, &view), Ok(()));
            let is_switch = view.tables.cases[0].is_some();
            assert_eq!(is_switch, ["row", "balanced"].contains(&shape));
            measure_for_a_while(&format!("fcs_view_rewrite_{shape}_n{n}"), || {
                let _ = black_box(rewrite(black_box(from)));
            });
            measure_for_a_while(&format!("fcs_view_{shape}_n{n}"), || {
                let view = rewrite(black_box(from)).expect("a view");
                let _ = black_box(check_view(from, &view));
            });
        }
    }
}

/// A row of tests, each of which may leave for a block of its own, and one last
/// `switch` that leads to all of those: each has a shallow and a deep way in.
fn shallow_and_deep(n: usize) -> Vec<Term> {
    let tests = (n - 1) / 2;
    let leave = |b: usize| tests + 1 + b;
    (0..2 * tests + 1)
        .map(|b| match b {
            _ if b < tests => Term::Cond(b + 1, leave(b)),
            _ if b == tests => Term::switch((0..tests).map(leave)),
            _ => Term::Ret,
        })
        .collect()
}

/// `while (c) { .. }` in a row, three blocks each.
fn loops(n: usize) -> Vec<Term> {
    let last = (n - 1) / 3 * 3;
    (0..=last)
        .map(|b| match b % 3 {
            _ if b == last => Term::Ret,
            0 => Term::Cond(b + 1, b + 3),
            1 => Term::Br(b + 1),
            _ => Term::Br(b - 2),
        })
        .collect()
}

/// The same, but each loop may also be left for one exit that all share.
fn loops_shared_exit(n: usize) -> Vec<Term> {
    let mut terms = loops(n);
    let exit = terms.len();
    let bodies = terms.iter_mut().skip(1).step_by(3);
    bodies.for_each(|term| {
        if let Term::Br(next) = *term {
            *term = Term::Cond(next, exit);
        }
    });
    terms.push(Term::Ret);
    terms
}

/// Loops in one another: n/2 heads, each the first block of the body of the one
/// before, and then their last blocks, which repeat them from the inside out.
fn loop_nest(n: usize) -> Vec<Term> {
    let depth = (n - 1) / 2;
    (0..=2 * depth)
        .map(|b| match b {
            _ if b < depth => Term::Br(b + 1),
            _ if b == 2 * depth => Term::Ret,
            _ => Term::Cond(2 * depth - 1 - b, b + 1),
        })
        .collect()
}

/// One loop in which every second block may leave for a `return` of its own.
fn exits(n: usize) -> Vec<Term> {
    // Block 0, the loop's blocks `1..=end`, then one `return` for each test.
    let tests = (n - 1) / 3;
    let end = 2 * tests;
    (0..=end + tests)
        .map(|b| match b {
            0 => Term::Br(1),
            _ if b > end => Term::Ret,
            _ if b % 2 == 1 => Term::Cond(b + 1, end + 1 + b / 2),
            _ if b == end => Term::Br(1),
            _ => Term::Br(b + 1),
        })
        .collect()
}

/// Loops nested sixteen deep, as [`loop_nest`], one nest after another.
fn nest(n: usize) -> Vec<Term> {
    // A nest is `loop_nest` without its `return`, so it goes on to the next one.
    const NEST: usize = 32;
    let row = n / NEST;
    let shifted = |i: usize| {
        let by = move |to: usize| i * NEST + to;
        let nest = loop_nest(NEST + 1).into_iter().take(NEST);
        nest.map(move |term| match term {
            Term::Br(x) => Term::Br(by(x)),
            Term::Cond(t, f) => Term::Cond(by(t), by(f)),
            other => other,
        })
    };
    (0..row).flat_map(shifted).chain([Term::Ret]).collect()
}

/// The one-pass planner: on the diamonds of [`fcs_planning`], and how it grows
/// with the function. In a `ladder` all tests share one exit.
fn fcs_linear_planning() {
    type Shape = (&'static str, fn(usize) -> Vec<Term>);
    let shapes: [Shape; 10] = [
        ("diamonds", diamonds),
        ("crossing", crossing),
        ("dispatch", dispatch),
        ("ladder", ladder),
        ("shallow_and_deep", shallow_and_deep),
        ("loops", loops),
        ("loops_shared_exit", loops_shared_exit),
        ("exits", exits),
        ("nest", nest),
        ("loop_nest", loop_nest),
    ];
    let bench = |shape: &str, terms: fn(usize) -> Vec<Term>, n: usize, iters: usize| {
        let cfg = Cfg::whole(terms(n), vec![0]).expect("the shape is admitted");
        let empty = vec![false; cfg.n()];
        let nodes = Nodes {
            named: cfg.n(),
            empty: &empty,
            can_leave: &empty,
        };
        let plan_once = || {
            black_box(planner::plan(black_box(&cfg), nodes)).expect("planned");
        };
        measure(&format!("fcs_linear_plan_{shape}_n{n}"), iters, plan_once);
        measure_alloc(&format!("alloc_fcs_linear_plan_{shape}_n{n}"), 1, plan_once);
    };
    for n in [4, 6] {
        bench("diamonds", diamonds, n, 2_000);
    }
    for (shape, terms) in shapes {
        for n in [512, 1_024, 2_048, 4_096] {
            bench(shape, terms, n, 40);
        }
    }
}

fn main() {
    fcs_planning();
    fcs_checking();
    fcs_linear_planning();

    let (successors, predecessors) = synthetic_cfg(96);
    let node_count = successors.len();
    let facts = CfgFactCache::analyze(&successors, &predecessors);
    let imm_dom =
        fission_midend_structuring::cfg_analysis::ImmDomTree::compute(&successors, &predecessors);

    measure("cfg_fact_cache_analyze_96", 500, || {
        black_box(CfgFactCache::analyze(
            black_box(&successors),
            black_box(&predecessors),
        ));
    });

    measure("cfg_edges_analyze_96", 2_000, || {
        black_box(CfgAnalysis::analyze(
            black_box(&successors),
            black_box(&predecessors),
        ));
    });

    measure("cfg_dom_tree_analyze_96", 2_000, || {
        black_box(DomTree::analyze(
            black_box(&successors),
            black_box(&predecessors),
        ));
    });

    measure("cfg_postdom_tree_analyze_96", 2_000, || {
        black_box(PostDomTree::analyze(
            black_box(&successors),
            black_box(&predecessors),
        ));
    });

    measure("cfg_imm_dom_compute_96", 2_000, || {
        black_box(
            fission_midend_structuring::cfg_analysis::ImmDomTree::compute(
                black_box(&successors),
                black_box(&predecessors),
            ),
        );
    });

    measure("cfg_imm_postdom_compute_96", 2_000, || {
        black_box(
            fission_midend_structuring::cfg_analysis::ImmPostDomTree::compute(
                black_box(&successors),
                black_box(&predecessors),
            ),
        );
    });

    let dom_frontier = DominanceFrontier::compute(&predecessors, &imm_dom);
    measure("cfg_dominance_frontier_96", 2_000, || {
        black_box(DominanceFrontier::compute(
            black_box(&predecessors),
            black_box(&imm_dom),
        ));
    });

    measure("cfg_scc_analyze_96", 2_000, || {
        black_box(fission_midend_structuring::SccAnalysis::analyze(
            black_box(&successors),
            black_box(&predecessors),
        ));
    });

    measure("cfg_compute_follow_blocks_96", 500, || {
        black_box(fission_midend_structuring::compute_follow_blocks(
            black_box(&successors),
            black_box(&predecessors),
            black_box(&facts),
            node_count,
        ));
    });

    measure("cfg_dom_frontier_contains", 50_000, || {
        black_box(dom_frontier.contains(black_box(42), black_box(8)));
    });

    measure("cfg_compute_rpo_96", 5_000, || {
        black_box(compute_rpo(0, black_box(&successors), node_count));
    });

    measure("cfg_reachable_from", 5_000, || {
        black_box(reachable_from(0, black_box(&successors)));
    });

    measure("cfg_reverse_reachable_from", 5_000, || {
        black_box(reverse_reachable_from(
            node_count - 1,
            black_box(&predecessors),
        ));
    });

    // A balanced idom tree with RPO numbers decreasing toward the root.
    let idom: Vec<usize> = (0..64)
        .map(|i| if i == 0 { 0 } else { (i - 1) / 2 })
        .collect();
    let rpo_number: Vec<usize> = (0..64).map(|i| 64 - i).collect();
    measure("cfg_cooper_intersect", 50_000, || {
        black_box(cooper_intersect(
            black_box(63),
            black_box(40),
            black_box(&idom),
            black_box(&rpo_number),
        ));
    });

    // Boolean truth-table queries over a 10-atom formula (1024 rows).
    let a0 = var("a0");
    let a1 = var("a1");
    let a2 = var("a2");
    let a3 = var("a3");
    let a4 = var("a4");
    let a5 = var("a5");
    let a6 = var("a6");
    let a7 = var("a7");
    let a8 = var("a8");
    let a9 = var("a9");
    let left = or(
        and(a0.clone(), not(a1.clone())),
        and(a2.clone(), a3.clone()),
    );
    let right = or(
        and(a4.clone(), not(a5.clone())),
        and(a6.clone(), a7.clone()),
    );
    let tail = or(
        and(a8.clone(), not(a9.clone())),
        and(a9.clone(), a8.clone()),
    );
    let formula = or(and(left.clone(), right.clone()), tail.clone());
    let negated_left = or(not(a0.clone()), a1.clone());
    let equivalent_rhs = not(and(a2.clone(), a3.clone()));
    let equivalent_lhs = or(not(a2.clone()), not(a3.clone()));
    let care = and(a0.clone(), not(a1.clone()));

    measure("boolean_tabulate_10_atoms", 5_000, || {
        black_box(boolean::tabulate(black_box(&formula)));
    });
    measure("boolean_is_tautology_10_atoms", 5_000, || {
        black_box(boolean::is_tautology(black_box(&formula)));
    });
    measure("boolean_are_equivalent_10_atoms", 5_000, || {
        black_box(boolean::are_equivalent(
            black_box(&equivalent_lhs),
            black_box(&equivalent_rhs),
        ));
    });
    measure("boolean_implies_10_atoms", 5_000, || {
        black_box(boolean::implies(black_box(&left), black_box(&negated_left)));
    });
    measure("boolean_agree_where_10_atoms", 5_000, || {
        black_box(boolean::agree_where(
            black_box(&left),
            black_box(&right),
            black_box(&care),
        ));
    });

    let mut bdds = GuardBdds::new(1 << 16);
    let _ = bdds.build(&formula).expect("formula builds");
    measure("bdd_build_formula_10_atoms", 2_000, || {
        let mut bdds = GuardBdds::new(1 << 16);
        black_box(bdds.build(black_box(&formula)).expect("formula builds"));
    });
    measure("bdd_are_equivalent_10_atoms", 5_000, || {
        black_box(
            bdds.are_equivalent(black_box(&equivalent_lhs), black_box(&equivalent_rhs))
                .expect("bdd query answers"),
        );
    });

    for (nodes, iters) in [(16usize, 1_000usize), (64, 300), (256, 30)] {
        let (succ, pred) = synthetic_cfg(nodes);
        let name = format!("scaling_cfg_fact_cache_n{nodes}");
        measure(&name, iters, || {
            black_box(CfgFactCache::analyze(black_box(&succ), black_box(&pred)));
        });
    }

    for (atoms, iters) in [(4usize, 20_000usize), (8, 3_000), (12, 300)] {
        let scaled = chain_formula(atoms);
        let name = format!("scaling_boolean_tabulate_n{atoms}");
        measure(&name, iters, || {
            black_box(boolean::tabulate(black_box(&scaled)));
        });
    }

    measure_alloc("alloc_cfg_fact_cache_96", 100, || {
        black_box(CfgFactCache::analyze(
            black_box(&successors),
            black_box(&predecessors),
        ));
    });
    measure_alloc("alloc_compute_follow_blocks_96", 200, || {
        black_box(fission_midend_structuring::compute_follow_blocks(
            black_box(&successors),
            black_box(&predecessors),
            black_box(&facts),
            node_count,
        ));
    });
    measure_alloc("alloc_boolean_tabulate_10_atoms", 1_000, || {
        black_box(boolean::tabulate(black_box(&formula)));
    });
    measure_alloc("alloc_bdd_build_formula_10_atoms", 500, || {
        let mut bdds = GuardBdds::new(1 << 16);
        black_box(bdds.build(black_box(&formula)).expect("formula builds"));
    });
}
