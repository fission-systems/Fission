//! Standalone microbenchmark harness. No production dependencies.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: all allocator operations forward their arguments unchanged to System.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller supplies a valid nonzero layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller supplies a pointer and layout allocated by System.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: the caller supplies a valid System allocation and new size.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

pub fn measure<R>(name: &str, iters: usize, mut f: impl FnMut() -> R) {
    if !std::env::args().any(|arg| arg == "--bench") {
        black_box(f());
        println!("{name}: ok");
        return;
    }
    assert!(iters > 0);
    for _ in 0..iters.min(50) {
        black_box(f());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        drop(black_box(f()));
        samples.push(start.elapsed().as_nanos());
    }
    samples.sort_unstable();
    let mean = samples.iter().sum::<u128>() as f64 / iters as f64;
    let p50 = samples[iters / 2];
    let p95 = samples[(iters - 1) * 95 / 100];
    let min = samples[0];
    let ops = 1e9 / mean.max(1.0);
    println!(
        "{name:<36} iters={iters:<6} mean={mean:>9.1}ns  p50={p50:>7}ns  p95={p95:>7}ns  min={min:>7}ns  ({ops:>10.1} ops/s)"
    );
}

pub fn measure_alloc<R>(name: &str, iters: usize, mut f: impl FnMut() -> R) {
    if !std::env::args().any(|arg| arg == "--bench") {
        black_box(f());
        println!("{name}: ok");
        return;
    }
    assert!(iters > 0);
    for _ in 0..iters.min(20) {
        black_box(f());
    }
    let c0 = ALLOC_CALLS.load(Ordering::Relaxed);
    let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
    let d0 = DEALLOC_CALLS.load(Ordering::Relaxed);
    for _ in 0..iters {
        drop(black_box(f()));
    }
    let calls = ALLOC_CALLS.load(Ordering::Relaxed) - c0;
    let bytes = ALLOC_BYTES.load(Ordering::Relaxed) - b0;
    let deallocs = DEALLOC_CALLS.load(Ordering::Relaxed) - d0;
    println!(
        "{name:<36} iters={iters:<6} allocs/op={:>8.2}  bytes/op={:>10.1}  deallocs/op={:>8.2}",
        calls as f64 / iters as f64,
        bytes as f64 / iters as f64,
        deallocs as f64 / iters as f64
    );
}
