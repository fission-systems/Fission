//! Microbenchmarks for `fission-core` config, resource paths, work budget and
//! cooperative cancellation.
//!
//! Run with: `cargo bench --profile quick-release -p fission-core --bench throughput`

use fission_core::cancellation::{
    CancellationToken, is_current_cancelled_hot, with_cancellation_scope,
};
use fission_core::config::{DecompilerConfig, LogConfig, LogLevel};
use fission_core::path_config::PathConfig;
use fission_core::work_budget::{
    StageWorkLimits, WorkMeter, WorkStage, charge, is_exhausted, with_work_scope,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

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

fn main() {
    measure("log_level_parse", 30_000, || {
        black_box(LogLevel::parse(black_box("warning")));
    });

    let log_config = LogConfig::quiet();
    measure("log_config_is_enabled", 30_000, || {
        black_box(log_config.is_enabled());
    });
    measure("log_config_with_file", 20_000, || {
        black_box(LogConfig::with_file(black_box("/tmp/fission-bench.log")).is_enabled());
    });

    let decompiler = DecompilerConfig::default();
    measure("decompiler_effective_workers", 30_000, || {
        black_box(decompiler.effective_num_workers());
    });

    let paths = PathConfig {
        utils_root: Some(PathBuf::from("/synthetic/utils")),
        signatures_base: Some(PathBuf::from("/synthetic/signature-bundle")),
        fid_dir: Some(PathBuf::from("/synthetic/fid")),
        functions_dir: Some(PathBuf::from("/synthetic/functions")),
        types_dir: Some(PathBuf::from("/synthetic/types")),
        fidb_java_dir: Some(PathBuf::from("/synthetic/fidb")),
        gdt_dir: Some(PathBuf::from("/synthetic/typeinfo")),
        die_dir: Some(PathBuf::from("/synthetic/die")),
        patterns_dir: Some(PathBuf::from("/synthetic/patterns")),
        workspace_root: Some(PathBuf::from("/synthetic/workspace")),
    };
    measure("path_config_is_configured", 30_000, || {
        black_box(paths.is_configured());
    });
    measure("path_config_summary", 10_000, || {
        black_box(paths.summary().len());
    });
    measure("path_config_clone", 20_000, || {
        black_box(paths.clone());
    });

    let limits = StageWorkLimits {
        nir_build: 100_000,
        normalize: 100_000,
        render: 100_000,
    };
    let meter = WorkMeter::new(limits);
    let token = CancellationToken::new();
    measure("work_budget_scope_charge", 20_000, || {
        with_work_scope(meter.clone(), || {
            for _ in 0..8 {
                black_box(charge(WorkStage::Normalize, 1));
            }
            black_box(is_exhausted());
        });
    });
    measure("work_budget_charge_unscoped", 50_000, || {
        black_box(charge(WorkStage::Render, 1));
    });
    measure("work_meter_charge_8", 20_000, || {
        let fresh = WorkMeter::new(limits);
        for _ in 0..8 {
            black_box(fresh.charge(WorkStage::NirBuild, 1));
        }
        black_box(fresh.usage());
    });

    measure("cancellation_token_check", 30_000, || {
        black_box(token.check().is_ok());
    });
    measure("cancellation_scope_hot_check", 30_000, || {
        with_cancellation_scope(token.clone(), || {
            black_box(is_current_cancelled_hot());
        });
    });
    measure("cancellation_child_remaining", 20_000, || {
        let child = token.child(Some(Duration::from_secs(60)));
        black_box(child.remaining().is_some());
    });

    for (charge_count, iters) in [(8usize, 20_000usize), (64, 2_000), (512, 256)] {
        let scaling_meter = WorkMeter::new(StageWorkLimits::UNLIMITED);
        let name = format!("scaling_work_budget_charge_n{charge_count}");
        measure(&name, iters, || {
            for _ in 0..charge_count {
                black_box(scaling_meter.charge(WorkStage::Normalize, 1));
            }
            black_box(scaling_meter.usage());
        });
    }
    for (len, iters) in [(16usize, 20_000usize), (64, 10_000), (256, 5_000)] {
        let component = "x".repeat(len);
        let scaled_paths = PathConfig {
            utils_root: Some(PathBuf::from(format!("/{component}/utils"))),
            signatures_base: Some(PathBuf::from(format!("/{component}/signature-bundle"))),
            fid_dir: Some(PathBuf::from(format!("/{component}/fid"))),
            functions_dir: Some(PathBuf::from(format!("/{component}/functions"))),
            types_dir: Some(PathBuf::from(format!("/{component}/types"))),
            fidb_java_dir: Some(PathBuf::from(format!("/{component}/fidb"))),
            gdt_dir: Some(PathBuf::from(format!("/{component}/typeinfo"))),
            die_dir: Some(PathBuf::from(format!("/{component}/die"))),
            patterns_dir: Some(PathBuf::from(format!("/{component}/patterns"))),
            workspace_root: Some(PathBuf::from(format!("/{component}/workspace"))),
        };
        let name = format!("scaling_path_config_summary_n{len}");
        measure(&name, iters, || {
            black_box(scaled_paths.summary().len());
        });
    }

    measure_alloc("alloc_path_config_summary", 2_000, || {
        black_box(paths.summary().len());
    });
    measure_alloc("alloc_work_meter_new", 5_000, || {
        black_box(WorkMeter::new(limits));
    });
    measure_alloc("alloc_cancellation_child", 5_000, || {
        black_box(token.child(Some(Duration::from_secs(60))));
    });
    measure_alloc("alloc_log_level_parse", 5_000, || {
        black_box(LogLevel::parse(black_box("warning")));
    });
}
