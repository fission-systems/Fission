//! Microbenchmarks for `fission-midend-normalize`: expression/statement/body
//! normalization and a public normalize pass on synthetic PreHIR (zero
//! external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-midend-normalize --bench throughput`

use fission_midend_core::ir::NirBindingOrigin;
use fission_midend_normalize::pipeline::normalize_expr;
use fission_midend_normalize::recovery::join_coalescing_pass;
use fission_midend_normalize::{
    apply_rule_normalization, normalize_function_body, normalize_stmt, propagate_copies_in_runs,
};
use fission_midend_prehir::ir::{
    NirType, PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt,
    PreHirUnaryOp, StmtOrigin,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::rc::Rc;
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

fn int_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn uint_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: false,
    }
}

fn make_expr(chains: usize) -> PreHirExpr {
    let ty = uint_ty();
    let mut expr = PreHirExpr::Var("seed".to_string());
    for i in 0..chains {
        let rhs = match i % 4 {
            0 => PreHirExpr::Const(i as i64, ty.clone()),
            1 => PreHirExpr::Const(0, ty.clone()),
            2 => PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(PreHirExpr::Var(format!("v{i}"))),
            },
            _ => PreHirExpr::Const(1, ty.clone()),
        };
        let op = match i % 6 {
            0 => PreHirBinaryOp::Add,
            1 => PreHirBinaryOp::Xor,
            2 => PreHirBinaryOp::Mul,
            3 => PreHirBinaryOp::And,
            4 => PreHirBinaryOp::Shr,
            _ => PreHirBinaryOp::Sub,
        };
        expr = PreHirExpr::Binary {
            op,
            lhs: Box::new(expr),
            rhs: Box::new(rhs),
            ty: ty.clone(),
        };
    }
    PreHirExpr::Unary {
        op: PreHirUnaryOp::Neg,
        expr: Box::new(expr),
        ty: ty.clone(),
    }
}

fn make_stmt() -> PreHirStmt {
    let ty = int_ty();
    // A block of nested if/assign/goto statements representative of PreHIR
    // cleanup work.
    let mut then_body = Vec::new();
    let mut else_body = Vec::new();
    for i in 0..16usize {
        then_body.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(format!("t_{i}")),
            rhs: PreHirExpr::Binary {
                op: if i % 2 == 0 {
                    PreHirBinaryOp::Add
                } else {
                    PreHirBinaryOp::Xor
                },
                lhs: Box::new(PreHirExpr::Var(format!("x_{i}"))),
                rhs: Box::new(PreHirExpr::Const(i as i64, ty.clone())),
                ty: ty.clone(),
            },
            origin: StmtOrigin::NONE,
        });
        if i % 4 == 0 {
            then_body.push(PreHirStmt::If {
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var(format!("t_{i}"))),
                    rhs: Box::new(PreHirExpr::Const(0, ty.clone())),
                    ty: ty.clone(),
                },
                then_body: Rc::new(vec![PreHirStmt::Goto(format!("L_{i}"))]),
                else_body: Rc::new(vec![]),
                origin: StmtOrigin::NONE,
            });
        }
        else_body.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(format!("y_{i}")),
            rhs: PreHirExpr::Var(format!("x_{i}")),
            origin: StmtOrigin::NONE,
        });
    }
    PreHirStmt::Block(Rc::new(vec![
        PreHirStmt::Label("body".to_string()),
        PreHirStmt::If {
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: Rc::new(then_body),
            else_body: Rc::new(else_body),
            origin: StmtOrigin::NONE,
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("t_1".to_string())), StmtOrigin::NONE),
    ]))
}

fn make_body(stmt_count: usize) -> Vec<PreHirStmt> {
    let ty = int_ty();
    let mut body = Vec::with_capacity(stmt_count * 3);
    body.push(PreHirStmt::Label("entry".to_string()));
    for i in 0..stmt_count {
        body.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(format!("v_{i}")),
            rhs: PreHirExpr::Binary {
                op: if i % 2 == 0 {
                    PreHirBinaryOp::Add
                } else {
                    PreHirBinaryOp::Xor
                },
                lhs: Box::new(PreHirExpr::Var(format!("v_{}", i.saturating_sub(1)))),
                rhs: Box::new(PreHirExpr::Const((i % 7) as i64, ty.clone())),
                ty: ty.clone(),
            },
            origin: StmtOrigin::NONE,
        });
        if i % 8 == 0 {
            body.push(PreHirStmt::If {
                cond: PreHirExpr::Var(format!("v_{i}")),
                then_body: Rc::new(vec![PreHirStmt::Goto(format!("L_{i}"))]),
                else_body: Rc::new(vec![PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(format!("copy_{i}")),
                    rhs: PreHirExpr::Var(format!("v_{i}")),
                    origin: StmtOrigin::NONE,
                }]),
                origin: StmtOrigin::NONE,
            });
            body.push(PreHirStmt::Label(format!("L_{i}")));
        }
    }
    body.push(PreHirStmt::Label("exit".to_string()));
    body.push(PreHirStmt::Return(
        Some(PreHirExpr::Var(format!(
            "v_{}",
            stmt_count.saturating_sub(1)
        ))),
        StmtOrigin::NONE,
    ));
    body
}

/// `depth` joins nested one inside the next, the shape a structured body of a
/// huge function has: each `if` assigns `a_i` in one arm and `b_i` in the
/// other, holds the next join in its else-arm, and reads `b_i` after it.
fn make_join_function(depth: usize) -> PreHirFunction {
    let ty = int_ty();
    let assign = |name: String| PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name),
        rhs: PreHirExpr::Var("seed".to_string()),
        origin: StmtOrigin::NONE,
    };
    let mut inner: Vec<PreHirStmt> = Vec::new();
    for i in (0..depth).rev() {
        let mut else_body = vec![assign(format!("b_{i}"))];
        // The join variable is written last, after the nested join.
        else_body.splice(0..0, inner);
        inner = vec![
            PreHirStmt::If {
                cond: PreHirExpr::Var("seed".to_string()),
                then_body: Rc::new(vec![assign(format!("a_{i}"))]),
                else_body: Rc::new(else_body),
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Expr(PreHirExpr::Var(format!("b_{i}")), StmtOrigin::NONE),
        ];
    }
    let mut func = make_function(inner);
    func.locals = (0..depth)
        .flat_map(|i| [format!("a_{i}"), format!("b_{i}")])
        .map(|name| PreHirBinding {
            name,
            ty: ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        })
        .collect();
    func
}

fn make_function(body: Vec<PreHirStmt>) -> PreHirFunction {
    PreHirFunction {
        name: "bench".to_string(),
        params: vec![PreHirBinding {
            name: "seed".to_string(),
            ty: int_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: (0..16)
            .map(|i| PreHirBinding {
                name: format!("v_{i}"),
                ty: int_ty(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            })
            .collect(),
        return_type: int_ty(),
        body,
        ..Default::default()
    }
}

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..iters.min(72) {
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

fn main() {
    let expr = make_expr(64);
    let stmt = make_stmt();
    let body = make_body(48);
    let func = make_function(body.clone());

    measure("normalize_expr_64", 500, || {
        let mut work = expr.clone();
        normalize_expr(black_box(&mut work));
        black_box(work);
    });

    measure("normalize_stmt_32", 1_000, || {
        let mut work = stmt.clone();
        normalize_stmt(black_box(&mut work));
        black_box(work);
    });

    measure("normalize_function_body_48", 200, || {
        let mut work = body.clone();
        normalize_function_body(black_box(&mut work));
        black_box(work.len());
    });

    measure("propagate_copies_in_runs_48", 200, || {
        let mut work = func.clone();
        black_box(propagate_copies_in_runs(black_box(&mut work)));
    });

    measure("apply_rule_normalization_48", 100, || {
        let mut work = func.clone();
        black_box(apply_rule_normalization(black_box(&mut work)));
    });

    measure("prehir_function_clone_48", 2_000, || {
        black_box(func.clone());
    });

    for &chains in &[16usize, 64, 256] {
        let scaled = make_expr(chains);
        let name = format!("scaling_normalize_expr_n{chains}");
        let iters = match chains {
            16 => 1_000,
            64 => 200,
            _ => 30,
        };
        measure(&name, iters, || {
            let mut work = scaled.clone();
            normalize_expr(black_box(&mut work));
            black_box(work);
        });
    }

    for &stmts in &[16usize, 64, 256] {
        let scaled_body = make_body(stmts);
        let name = format!("scaling_normalize_body_n{stmts}");
        let iters = match stmts {
            16 => 500,
            64 => 100,
            _ => 20,
        };
        measure(&name, iters, || {
            let mut work = scaled_body.clone();
            normalize_function_body(black_box(&mut work));
            black_box(work.len());
        });
    }

    // Includes the clone of the input, which is linear in `depth`.
    for &depth in &[64usize, 256, 1024] {
        let func = make_join_function(depth);
        let name = format!("scaling_join_coalescing_n{depth}");
        let iters = match depth {
            64 => 500,
            256 => 100,
            _ => 20,
        };
        measure(&name, iters, || {
            let mut work = func.clone();
            black_box(join_coalescing_pass(black_box(&mut work)));
        });
    }

    measure_alloc("alloc_normalize_expr_64", 200, || {
        let mut work = expr.clone();
        normalize_expr(black_box(&mut work));
        black_box(work);
    });

    measure_alloc("alloc_normalize_stmt_32", 300, || {
        let mut work = stmt.clone();
        normalize_stmt(black_box(&mut work));
        black_box(work);
    });

    measure_alloc("alloc_normalize_function_body_48", 100, || {
        let mut work = body.clone();
        normalize_function_body(black_box(&mut work));
        black_box(work.len());
    });

    measure_alloc("alloc_apply_rule_normalization_48", 100, || {
        let mut work = func.clone();
        black_box(apply_rule_normalization(black_box(&mut work)));
    });
}
