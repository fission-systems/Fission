//! Microbenchmarks for `fission-crypto` pattern construction and byte scanning.
//!
//! Run with: `cargo bench --profile quick-release -p fission-crypto --bench throughput`

use fission_crypto::{all_patterns, patterns, scan};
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
    let pats = all_patterns(false);

    measure("all_patterns_le_cached", 50_000, || {
        black_box(all_patterns(false).len());
    });
    measure("all_patterns_be_cached", 50_000, || {
        black_box(all_patterns(true).len());
    });
    measure("patterns_le_build", 200, || {
        black_box(patterns(false).len());
    });

    let clean: Vec<u8> = (0..16 * 1024).map(|i| (i * 73 % 251) as u8).collect();
    measure("scan_clean_16k", 200, || {
        black_box(scan(black_box(&clean), pats, 32).len());
    });

    // Embed a long constant in a synthetic 16 KiB window so scanning exercises hits.
    let mut with_hit = clean.clone();
    let needle = pats
        .iter()
        .max_by_key(|p| p.bytes.len())
        .expect("patterns built");
    let at = 4096;
    with_hit[at..at + needle.bytes.len()].copy_from_slice(&needle.bytes);
    measure("scan_with_hit_16k", 200, || {
        black_box(scan(black_box(&with_hit), pats, 32).len());
    });

    let clean_64k: Vec<u8> = (0..64 * 1024).map(|i| (i * 29 % 253) as u8).collect();
    measure("scan_clean_64k", 100, || {
        black_box(scan(black_box(&clean_64k), pats, 64).len());
    });

    for (len, iters) in [(4096usize, 500usize), (16384, 150), (65536, 50)] {
        let scaled_clean: Vec<u8> = (0..len).map(|i| (i * 73 % 251) as u8).collect();
        let name = format!("scaling_scan_clean_n{len}");
        measure(&name, iters, || {
            black_box(scan(black_box(&scaled_clean), pats, 32).len());
        });
    }

    measure_alloc("alloc_scan_clean_16k", 100, || {
        black_box(scan(black_box(&clean), pats, 32).len());
    });
    measure_alloc("alloc_patterns_le_build", 100, || {
        black_box(patterns(false).len());
    });
    measure_alloc("alloc_pattern_label", 10_000, || {
        black_box(pats[0].label().len());
    });
    measure_alloc("alloc_all_patterns_cached", 20_000, || {
        black_box(all_patterns(false).len());
    });
}
