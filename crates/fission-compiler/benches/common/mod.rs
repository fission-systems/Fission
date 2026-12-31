//! Timing loop and counting allocator shared by this crate's benches.
//!
//! Reports per-case mean, p50, p95, min and ops/s, and heap allocations per operation
//! (`allocs/op`, `bytes/op`, `deallocs/op`). Modeled on `crates/fission-mcp/benches`.

// Each bench target uses part of this module.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// The function every bench compiles.
pub const CLAMP_ADD: &str = r#"
int clamp_add(int a, int b) {
    int s = a + b;
    if (s > 10) {
        return 10;
    }
    if (s < -10) {
        return -10;
    }
    return s;
}
"#;

pub struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards its arguments unchanged to `System` and returns its result.
// The only addition is atomic counter updates, which neither allocate nor unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: `layout` is the caller's, passed on unchanged; the caller of
        // `GlobalAlloc::alloc` already guarantees the non-zero size `System.alloc` requires.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which
        // only forwards to `System`, so they are valid for `System.dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged; `ptr`
        // came from this allocator (that is, from `System`) with `layout`, and the caller of
        // `GlobalAlloc::realloc` guarantees `new_size` is non-zero and does not overflow.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

pub fn header() {
    println!(
        "{:<28} {:>9} {:>9} {:>9} {:>9} {:>12} {:>9} {:>9} {:>9}",
        "case",
        "mean ns",
        "p50 ns",
        "p95 ns",
        "min ns",
        "ops/s",
        "allocs/op",
        "bytes/op",
        "frees/op"
    );
}

/// Time `f` `iters` times after a warmup and print one line. Setup belongs outside `f`.
pub fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    for _ in 0..iters.min(50) {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    let (calls0, bytes0, frees0) = counters();
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_nanos());
    }
    let (calls1, bytes1, frees1) = counters();
    // The sample vector's own growth is excluded by reserving it above; what is left is `f`.
    samples.sort_unstable();
    let n = samples.len().max(1);
    let mean = samples.iter().sum::<u128>() / n as u128;
    let pick = |q: usize| samples[(n * q / 100).min(n - 1)];
    let ops = 1_000_000_000u128.checked_div(mean).unwrap_or(0);
    let per = |a: usize, b: usize| (b - a) / n;
    println!(
        "{:<28} {:>9} {:>9} {:>9} {:>9} {:>12} {:>9} {:>9} {:>9}",
        name,
        mean,
        pick(50),
        pick(95),
        samples.first().copied().unwrap_or(0),
        ops,
        per(calls0, calls1),
        per(bytes0, bytes1),
        per(frees0, frees1),
    );
}

fn counters() -> (usize, usize, usize) {
    (
        ALLOC_CALLS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
        DEALLOC_CALLS.load(Ordering::Relaxed),
    )
}
