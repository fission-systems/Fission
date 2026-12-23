//! Microbenchmarks for `fission-presentation`: HIR tree polish via
//! `apply_hir_presentation` on synthetic HirFunction trees (zero external
//! deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-presentation --bench throughput`

use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, NirBinding, NirBindingOrigin, NirType,
    StmtOrigin,
};
use fission_presentation::{apply_hir_presentation, apply_hir_presentation_with_globals};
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

const BODY_STMTS: usize = 64;

fn int_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn make_function(blocks: usize) -> HirFunction {
    let ty = int_ty();
    let mut body = Vec::with_capacity(blocks * 4);
    for i in 0..blocks {
        let var = format!("x_{i}");
        let next = format!("x_{}", i + 1);
        // Seed + overwrite shape: `x = seed; x = x + k;`
        body.push(HirStmt::Assign {
            lhs: HirLValue::Var(var.clone()),
            rhs: HirExpr::Const(i as i64, ty.clone()),
            origin: StmtOrigin::NONE,
        });
        body.push(HirStmt::Assign {
            lhs: HirLValue::Var(var.clone()),
            rhs: HirExpr::Binary {
                op: if i % 2 == 0 {
                    HirBinaryOp::Add
                } else {
                    HirBinaryOp::Xor
                },
                lhs: Box::new(HirExpr::Var(var.clone())),
                rhs: Box::new(HirExpr::Const((i % 13) as i64, ty.clone())),
                ty: ty.clone(),
            },
            origin: StmtOrigin::NONE,
        });
        if i % 4 == 0 {
            body.push(HirStmt::If {
                cond: HirExpr::Binary {
                    op: HirBinaryOp::Lt,
                    lhs: Box::new(HirExpr::Var(var.clone())),
                    rhs: Box::new(HirExpr::Const(100, ty.clone())),
                    ty: ty.clone(),
                },
                then_body: vec![HirStmt::Assign {
                    lhs: HirLValue::Var(next.clone()),
                    rhs: HirExpr::Var(var.clone()),
                    origin: StmtOrigin::NONE,
                }],
                else_body: vec![HirStmt::Assign {
                    lhs: HirLValue::Var(next.clone()),
                    rhs: HirExpr::Const(i as i64 * 2, ty.clone()),
                    origin: StmtOrigin::NONE,
                }],
                origin: StmtOrigin::NONE,
            });
        }
        if i % 8 == 0 {
            // Dead local assignment that presentation cleanup may drop.
            body.push(HirStmt::Assign {
                lhs: HirLValue::Var(format!("dead_{i}")),
                rhs: HirExpr::Var(var.clone()),
                origin: StmtOrigin::NONE,
            });
        }
    }
    body.push(HirStmt::Return(
        Some(HirExpr::Var(format!("x_{}", blocks.saturating_sub(1)))),
        StmtOrigin::NONE,
    ));

    HirFunction {
        name: "bench".to_string(),
        params: vec![NirBinding {
            name: "seed".to_string(),
            ty: int_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: (0..blocks)
            .map(|i| NirBinding {
                name: format!("x_{i}"),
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
    let func64 = make_function(BODY_STMTS);
    let func128 = make_function(BODY_STMTS * 2);
    let globals: HashSet<String> = ["x_0".to_string()].into_iter().collect();

    measure("hir_function_clone_64", 2_000, || {
        black_box(func64.clone());
    });

    measure("apply_hir_presentation_64", 200, || {
        let mut work = func64.clone();
        apply_hir_presentation(black_box(&mut work));
        black_box(work.body.len());
    });

    measure("presentation_with_globals_64", 200, || {
        let mut work = func64.clone();
        apply_hir_presentation_with_globals(black_box(&mut work), &globals);
        black_box(work.body.len());
    });

    measure("apply_hir_presentation_128", 100, || {
        let mut work = func128.clone();
        apply_hir_presentation(black_box(&mut work));
        black_box(work.body.len());
    });

    for &blocks in &[16usize, 64, 256] {
        let scaled = make_function(blocks);
        let iters = match blocks {
            16 => 300,
            64 => 100,
            _ => 20,
        };
        let name = format!("scaling_presentation_n{blocks}");
        measure(&name, iters, || {
            let mut work = scaled.clone();
            apply_hir_presentation(black_box(&mut work));
            black_box(work.body.len());
        });
        let name = format!("scaling_pres_globals_n{blocks}");
        measure(&name, iters, || {
            let mut work = scaled.clone();
            apply_hir_presentation_with_globals(black_box(&mut work), &globals);
            black_box(work.body.len());
        });
    }

    measure_alloc("alloc_hir_function_clone_64", 500, || {
        black_box(func64.clone());
    });

    measure_alloc("alloc_apply_hir_presentation_64", 100, || {
        let mut work = func64.clone();
        apply_hir_presentation(black_box(&mut work));
        black_box(work.body.len());
    });

    measure_alloc("alloc_presentation_with_globals_64", 100, || {
        let mut work = func64.clone();
        apply_hir_presentation_with_globals(black_box(&mut work), &globals);
        black_box(work.body.len());
    });
}
