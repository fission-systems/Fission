//! Microbenchmarks for `fission-midend-core`: HIR expression formatting/type
//! queries, logical folds, label cleanup and variable renaming on synthetic
//! HIR (zero external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-midend-core --bench throughput`

use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, HirUnaryOp, NirBinding,
    NirBindingOrigin, NirType, StmtOrigin,
};
use fission_midend_core::util::{
    cleanup_redundant_labels, collect_referenced_label_counts, collect_referenced_labels,
    expr_has_side_effecting_call, expr_type, fold_logical_chain, format_expr_key,
    format_lvalue_key, negate_expr, rename_vars_in_stmts, simplify_logical_expr, strip_casts,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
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

const EXPR_LEAVES: usize = 64;
const STMT_COUNT: usize = 64;

fn int_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn make_expr(leaves: usize) -> HirExpr {
    let ty = int_ty();
    let mut expr = HirExpr::Var("seed".to_string());
    for i in 0..leaves {
        let rhs = if i % 2 == 0 {
            HirExpr::Const(i as i64, ty.clone())
        } else {
            HirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(HirExpr::Var(format!("v{i}"))),
            }
        };
        let op = match i % 5 {
            0 => HirBinaryOp::Add,
            1 => HirBinaryOp::Xor,
            2 => HirBinaryOp::Mul,
            3 => HirBinaryOp::Eq,
            _ => HirBinaryOp::Shr,
        };
        expr = HirExpr::Binary {
            op,
            lhs: Box::new(expr),
            rhs: Box::new(rhs),
            ty: ty.clone(),
        };
    }
    expr
}

fn make_logical_expr() -> HirExpr {
    let ty = NirType::Bool;
    let mut expr = HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: Box::new(HirExpr::Var("flag_0".to_string())),
        ty: ty.clone(),
    };
    for i in 1..32usize {
        let next = if i % 3 == 0 {
            HirExpr::Binary {
                op: HirBinaryOp::And,
                lhs: Box::new(HirExpr::Var(format!("flags{i}"))),
                rhs: Box::new(HirExpr::Const(1, int_ty())),
                ty: ty.clone(),
            }
        } else {
            HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: Box::new(HirExpr::Var(format!("flag_{i}"))),
                ty: ty.clone(),
            }
        };
        expr = HirExpr::Binary {
            op: if i % 2 == 0 {
                HirBinaryOp::LogicalAnd
            } else {
                HirBinaryOp::LogicalOr
            },
            lhs: Box::new(expr),
            rhs: Box::new(next),
            ty: ty.clone(),
        };
    }
    expr
}

fn make_body(stmt_count: usize) -> Vec<HirStmt> {
    let ty = int_ty();
    let mut body = Vec::with_capacity(stmt_count * 3);
    body.push(HirStmt::Label("entry".to_string()));
    for i in 0..stmt_count {
        let name = format!("tmp_{i}");
        let src = format!("tmp_{}", i.saturating_sub(1));
        let rhs = HirExpr::Binary {
            op: if i % 2 == 0 {
                HirBinaryOp::Add
            } else {
                HirBinaryOp::Xor
            },
            lhs: Box::new(HirExpr::Var(src)),
            rhs: Box::new(HirExpr::Const(i as i64, ty.clone())),
            ty: ty.clone(),
        };
        body.push(HirStmt::Assign {
            lhs: HirLValue::Var(name.clone()),
            rhs,
            origin: StmtOrigin::NONE,
        });
        if i % 4 == 0 {
            let target = format!("L_{}", i + 4);
            body.push(HirStmt::If {
                cond: HirExpr::Binary {
                    op: HirBinaryOp::Lt,
                    lhs: Box::new(HirExpr::Var(name.clone())),
                    rhs: Box::new(HirExpr::Const(100, ty.clone())),
                    ty: ty.clone(),
                },
                then_body: vec![HirStmt::Goto(target.clone())],
                else_body: vec![HirStmt::Assign {
                    lhs: HirLValue::Var(format!("acc_{i}")),
                    rhs: HirExpr::Var(name.clone()),
                    origin: StmtOrigin::NONE,
                }],
                origin: StmtOrigin::NONE,
            });
            body.push(HirStmt::Label(target));
        }
        if i % 8 == 0 {
            body.push(HirStmt::Label(format!("L_{i}")));
        }
    }
    body.push(HirStmt::Label("exit".to_string()));
    body.push(HirStmt::Return(
        Some(HirExpr::Var(format!(
            "tmp_{}",
            stmt_count.saturating_sub(1)
        ))),
        StmtOrigin::NONE,
    ));
    body
}

fn make_function(body: Vec<HirStmt>) -> HirFunction {
    HirFunction {
        name: "bench".to_string(),
        params: vec![NirBinding {
            name: "seed".to_string(),
            ty: int_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "tmp_0".to_string(),
            ty: int_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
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
    let expr = make_expr(EXPR_LEAVES);
    let lvalue = HirLValue::Index {
        base: Box::new(expr.clone()),
        index: Box::new(HirExpr::Var("idx".to_string())),
        elem_ty: int_ty(),
    };
    let logical = make_logical_expr();
    let body = make_body(STMT_COUNT);
    let func = make_function(body.clone());
    let global_refs: HashSet<String> = ["L_0".to_string(), "exit".to_string()]
        .into_iter()
        .collect();
    let renames: Vec<(String, String)> = (0..32)
        .map(|i| (format!("tmp_{i}"), format!("renamed_{i}")))
        .collect();
    let logical_leaves: Vec<HirExpr> = (0..32).map(|i| HirExpr::Var(format!("cond_{i}"))).collect();

    measure("format_expr_key_64", 2_000, || {
        black_box(format_expr_key(black_box(&expr)));
    });

    measure("format_lvalue_key_64", 2_000, || {
        black_box(format_lvalue_key(black_box(&lvalue)));
    });

    measure("expr_type_64", 200_000, || {
        black_box(expr_type(black_box(&expr)));
    });

    measure("expr_has_side_effecting_call_64", 100_000, || {
        black_box(expr_has_side_effecting_call(black_box(&expr)));
    });

    measure("simplify_logical_expr_31", 5_000, || {
        black_box(simplify_logical_expr(black_box(logical.clone())));
    });

    measure("fold_logical_chain_32", 50_000, || {
        black_box(fold_logical_chain(
            black_box(logical_leaves.clone()),
            HirBinaryOp::LogicalAnd,
        ));
    });

    measure("negate_strip_casts_64", 50_000, || {
        let negated = negate_expr(black_box(expr.clone()));
        black_box(strip_casts(&negated));
    });

    measure("collect_referenced_labels_64", 5_000, || {
        black_box(collect_referenced_labels(black_box(&body)));
    });

    measure("collect_referenced_label_counts_64", 5_000, || {
        black_box(collect_referenced_label_counts(black_box(&body)));
    });

    measure("cleanup_redundant_labels_64", 3_000, || {
        black_box(cleanup_redundant_labels(
            black_box(body.clone()),
            Some(&global_refs),
        ));
    });

    measure("rename_vars_in_stmts_64", 3_000, || {
        let mut work = body.clone();
        rename_vars_in_stmts(black_box(&mut work), &renames);
        black_box(work.len());
    });

    measure("hir_function_clone_64", 3_000, || {
        black_box(func.clone());
    });

    for &leaves in &[16usize, 64, 256] {
        let scaled = make_expr(leaves);
        let name = format!("scaling_format_expr_n{leaves}");
        let iters = match leaves {
            16 => 3_000,
            64 => 1_000,
            _ => 200,
        };
        measure(&name, iters, || {
            black_box(format_expr_key(black_box(&scaled)));
        });
    }

    for &stmts in &[16usize, 64, 256] {
        let scaled_body = make_body(stmts);
        let scaled_renames: Vec<(String, String)> = (0..stmts)
            .map(|i| (format!("tmp_{i}"), format!("renamed_{i}")))
            .collect();
        let name = format!("scaling_rename_stmts_n{stmts}");
        let iters = match stmts {
            16 => 2_000,
            64 => 500,
            _ => 100,
        };
        measure(&name, iters, || {
            let mut work = scaled_body.clone();
            rename_vars_in_stmts(black_box(&mut work), &scaled_renames);
            black_box(work.len());
        });
    }

    measure_alloc("alloc_format_expr_key_64", 1_000, || {
        black_box(format_expr_key(black_box(&expr)));
    });

    measure_alloc("alloc_collect_referenced_labels_64", 1_000, || {
        black_box(collect_referenced_labels(black_box(&body)));
    });

    measure_alloc("alloc_cleanup_redundant_labels_64", 500, || {
        black_box(cleanup_redundant_labels(
            black_box(body.clone()),
            Some(&global_refs),
        ));
    });

    measure_alloc("alloc_rename_vars_in_stmts_64", 500, || {
        let mut work = body.clone();
        rename_vars_in_stmts(black_box(&mut work), &renames);
        black_box(work.len());
    });
}
