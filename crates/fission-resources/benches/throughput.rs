//! Microbenchmarks for `fission-resources` embedded lookup and iteration.
//!
//! Run with: `cargo bench --profile quick-release -p fission-resources --bench throughput`

use fission_resources::{all, entry, files_under, get};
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

fn main() {
    let hit = "signatures/patterns/ghidra/x86-64gcc_patterns.xml";
    let miss = "signatures/patterns/ghidra/does-not-exist.xml";

    measure("get_hit", 50_000, || {
        black_box(get(black_box(hit)).map(|bytes| bytes.len()));
    });
    measure("get_miss", 50_000, || {
        black_box(get(black_box(miss)).map(|bytes| bytes.len()));
    });
    measure("entry_hit", 50_000, || {
        black_box(entry(black_box(hit)).map(|(name, bytes)| (name.len(), bytes.len())));
    });
    measure("files_under_ghidra", 5_000, || {
        let mut count = 0usize;
        let mut total = 0usize;
        for (name, bytes) in files_under("signatures/patterns/ghidra") {
            count += 1;
            total += name.len() + bytes.len();
        }
        black_box((count, total));
    });
    measure("all_iterate", 5_000, || {
        let mut count = 0usize;
        let mut total = 0usize;
        for (name, bytes) in all() {
            count += 1;
            total += name.len() + bytes.len();
        }
        black_box((count, total));
    });

    let prefix = "signatures/patterns/ghidra/";
    for len in [32usize, 64, 256] {
        let path = format!("{prefix}{}", "x".repeat(len - prefix.len()));
        let name = format!("scaling_get_path_n{len}");
        measure(&name, 50_000, || {
            black_box(get(black_box(&path)).map(|bytes| bytes.len()));
        });
        let name = format!("scaling_entry_path_n{len}");
        measure(&name, 50_000, || {
            black_box(entry(black_box(&path)).map(|(name, bytes)| (name.len(), bytes.len())));
        });
    }

    let first_ghidra = files_under("signatures/patterns/ghidra")
        .next()
        .expect("ghidra patterns embedded");
    measure_alloc("alloc_get_hit", 20_000, || {
        black_box(get(black_box(hit)).map(|bytes| bytes.len()));
    });
    measure_alloc("alloc_files_under_ghidra", 5_000, || {
        let mut count = 0usize;
        for (name, bytes) in files_under("signatures/patterns/ghidra") {
            count += name.len() + bytes.len();
        }
        black_box(count);
    });
    measure_alloc("alloc_copy_ghidra_file", 500, || {
        let bytes = get(black_box(first_ghidra.0)).expect("embedded file");
        black_box(bytes.to_vec());
    });
    measure_alloc("alloc_entry_name_to_string", 20_000, || {
        let (name, _) = entry(black_box(first_ghidra.0)).expect("embedded entry");
        black_box(name.to_string());
    });
}
