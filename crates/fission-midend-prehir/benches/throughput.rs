//! Microbenchmarks for `fission-midend-prehir`: HIR shape/counting gates,
//! expression keys, logical folds, label cleanup and a synthetic action
//! pipeline pass on PreHIR (zero external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-midend-prehir --bench throughput`

use fission_midend_core::ir::NirBindingOrigin;
use fission_midend_prehir::action_pipeline::{
    ActionGroup, Gate, GhidraActionConcept, PassCtx, Pipeline, Repeat, count_hir_blocks,
    count_hir_stmts, fn_pass, hir_shape, is_large_hir_function,
};
use fission_midend_prehir::ir::{
    NirType, PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt,
    PreHirUnaryOp, StmtOrigin,
};
use fission_midend_prehir::util::{
    cleanup_redundant_labels, expr_type, fold_logical_chain, format_expr_key,
    pre_hir_body_expr_nodes_fit_budget, pre_hir_function_expr_nodes_fit_budget,
    simplify_logical_expr,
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

const STMT_COUNT: usize = 64;

fn int_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn make_expr(leaves: usize) -> PreHirExpr {
    let ty = int_ty();
    let mut expr = PreHirExpr::Var("seed".to_string());
    for i in 0..leaves {
        let rhs = if i % 2 == 0 {
            PreHirExpr::Const(i as i64, ty.clone())
        } else {
            PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(PreHirExpr::Var(format!("v{i}"))),
            }
        };
        let op = match i % 5 {
            0 => PreHirBinaryOp::Add,
            1 => PreHirBinaryOp::Xor,
            2 => PreHirBinaryOp::Mul,
            3 => PreHirBinaryOp::Eq,
            _ => PreHirBinaryOp::Shr,
        };
        expr = PreHirExpr::Binary {
            op,
            lhs: Box::new(expr),
            rhs: Box::new(rhs),
            ty: ty.clone(),
        };
    }
    expr
}

fn make_logical_expr() -> PreHirExpr {
    let ty = NirType::Bool;
    let mut expr = PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: Box::new(PreHirExpr::Var("flag_0".to_string())),
        ty: ty.clone(),
    };
    for i in 1..32usize {
        let next = PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(PreHirExpr::Var(format!("flag_{i}"))),
            ty: ty.clone(),
        };
        expr = PreHirExpr::Binary {
            op: if i % 2 == 0 {
                PreHirBinaryOp::LogicalAnd
            } else {
                PreHirBinaryOp::LogicalOr
            },
            lhs: Box::new(expr),
            rhs: Box::new(next),
            ty: ty.clone(),
        };
    }
    expr
}

fn make_body(stmt_count: usize) -> Vec<PreHirStmt> {
    let ty = int_ty();
    let mut body = Vec::with_capacity(stmt_count * 2);
    body.push(PreHirStmt::Label("entry".to_string()));
    for i in 0..stmt_count {
        let name = format!("tmp_{i}");
        let rhs = PreHirExpr::Binary {
            op: if i % 2 == 0 {
                PreHirBinaryOp::Add
            } else {
                PreHirBinaryOp::Xor
            },
            lhs: Box::new(PreHirExpr::Var(format!("tmp_{}", i.saturating_sub(1)))),
            rhs: Box::new(PreHirExpr::Const(i as i64, ty.clone())),
            ty: ty.clone(),
        };
        body.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.clone()),
            rhs,
            origin: StmtOrigin::NONE,
        });
        if i % 4 == 0 {
            let target = format!("L_{}", i + 4);
            let then_body = Rc::new(vec![PreHirStmt::Goto(target.clone())]);
            let else_body = Rc::new(vec![PreHirStmt::Assign {
                lhs: PreHirLValue::Var(format!("acc_{i}")),
                rhs: PreHirExpr::Var(name.clone()),
                origin: StmtOrigin::NONE,
            }]);
            body.push(PreHirStmt::If {
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Lt,
                    lhs: Box::new(PreHirExpr::Var(name.clone())),
                    rhs: Box::new(PreHirExpr::Const(100, ty.clone())),
                    ty: ty.clone(),
                },
                then_body,
                else_body,
                origin: StmtOrigin::NONE,
            });
            body.push(PreHirStmt::Label(target));
        }
        if i % 8 == 0 {
            body.push(PreHirStmt::Label(format!("L_{i}")));
        }
    }
    body.push(PreHirStmt::Label("exit".to_string()));
    body.push(PreHirStmt::Return(
        Some(PreHirExpr::Var(format!(
            "tmp_{}",
            stmt_count.saturating_sub(1)
        ))),
        StmtOrigin::NONE,
    ));
    body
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
                name: format!("tmp_{i}"),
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

fn touch_first_expr(func: &mut PreHirFunction) -> bool {
    if let Some(PreHirStmt::Assign { .. }) = func.body.last_mut() {
        false
    } else if let Some(PreHirStmt::Return(Some(expr), _)) = func.body.last_mut() {
        *expr = PreHirExpr::Var("normalized".to_string());
        true
    } else {
        false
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
    let logical = make_logical_expr();
    let body = make_body(STMT_COUNT);
    let func = make_function(body.clone());
    let logical_leaves: Vec<PreHirExpr> = (0..32)
        .map(|i| PreHirExpr::Var(format!("cond_{i}")))
        .collect();

    measure("hir_shape_64", 20_000, || {
        black_box(hir_shape(black_box(&func)));
    });

    measure("count_hir_stmts_64", 20_000, || {
        black_box(count_hir_stmts(black_box(&func.body)));
    });

    measure("count_hir_blocks_64", 20_000, || {
        black_box(count_hir_blocks(black_box(&func.body)));
    });

    measure("is_large_hir_function_64", 20_000, || {
        black_box(is_large_hir_function(black_box(&func)));
    });

    measure("expr_nodes_fit_budget_64", 20_000, || {
        black_box(pre_hir_body_expr_nodes_fit_budget(
            black_box(&func.body),
            4096,
        ));
        black_box(pre_hir_function_expr_nodes_fit_budget(
            black_box(&func),
            4096,
        ));
    });

    measure("format_expr_key_64", 2_000, || {
        black_box(format_expr_key(black_box(&expr)));
    });

    measure("expr_type_64", 200_000, || {
        black_box(expr_type(black_box(&expr)));
    });

    measure("simplify_logical_expr_31", 5_000, || {
        black_box(simplify_logical_expr(black_box(logical.clone())));
    });

    measure("fold_logical_chain_32", 50_000, || {
        black_box(fold_logical_chain(
            black_box(logical_leaves.clone()),
            PreHirBinaryOp::LogicalAnd,
        ));
    });

    measure("cleanup_redundant_labels_64", 5_000, || {
        black_box(cleanup_redundant_labels(black_box(body.clone()), None));
    });

    let pipeline = Pipeline::new("bench_pipeline").group(group_with_gate().pass(fn_pass(
        "touch_first_expr",
        GhidraActionConcept::Normalize,
        touch_first_expr,
    )));
    measure("pipeline_single_pass_64", 5_000, || {
        let mut work = func.clone();
        let mut ctx = PassCtx {
            func: &mut work,
            perf: false,
            diag: false,
            stats: None,
            decomp_facts: None,
        };
        pipeline.run(&mut ctx);
        black_box(work.body.len());
    });

    for &stmts in &[16usize, 64, 256] {
        let scaled_body = make_body(stmts);
        let scaled_func = make_function(scaled_body);
        let name = format!("scaling_hir_shape_n{stmts}");
        let iters = match stmts {
            16 => 20_000,
            64 => 10_000,
            _ => 2_000,
        };
        measure(&name, iters, || {
            black_box(hir_shape(black_box(&scaled_func)));
        });
    }

    for &stmts in &[16usize, 64, 256] {
        let scaled_body = make_body(stmts);
        let name = format!("scaling_cleanup_labels_n{stmts}");
        let iters = match stmts {
            16 => 1_000,
            64 => 300,
            _ => 50,
        };
        measure(&name, iters, || {
            black_box(cleanup_redundant_labels(
                black_box(scaled_body.clone()),
                None,
            ));
        });
    }

    measure_alloc("alloc_expr_nodes_fit_budget_64", 1_000, || {
        black_box(pre_hir_body_expr_nodes_fit_budget(
            black_box(&func.body),
            4096,
        ));
        black_box(pre_hir_function_expr_nodes_fit_budget(
            black_box(&func),
            4096,
        ));
    });

    measure_alloc("alloc_format_expr_key_64", 1_000, || {
        black_box(format_expr_key(black_box(&expr)));
    });

    measure_alloc("alloc_cleanup_redundant_labels_64", 500, || {
        black_box(cleanup_redundant_labels(black_box(body.clone()), None));
    });

    measure_alloc("alloc_pipeline_single_pass_64", 500, || {
        let mut work = func.clone();
        let mut ctx = PassCtx {
            func: &mut work,
            perf: false,
            diag: false,
            stats: None,
            decomp_facts: None,
        };
        pipeline.run(&mut ctx);
        black_box(work.body.len());
    });
}

fn group_with_gate() -> ActionGroup {
    ActionGroup::new("bench_group", GhidraActionConcept::Normalize)
        .with_gate(Gate::NotLargeFunction)
        .with_repeat(Repeat::Once)
}
