//! Microbenchmarks for `fission-wasm`: idempotent `init()`, the JSON request
//! envelope, cheap validation/error paths that do not need a binary, and the
//! embedded processor list.
//!
//! Run with: `cargo bench --profile quick-release -p fission-wasm --bench throughput`

use fission_wasm::{PROCESSORS, handle, init};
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
    init();

    measure("init_idempotent", 100_000, || {
        init();
        black_box(());
    });

    measure("processors_membership", 100_000, || {
        black_box(PROCESSORS.contains(&"x86"));
    });

    let unknown_op = r#"{"op":"no_such_op"}"#;
    measure("handle_unknown_op", 5_000, || {
        let response = handle(black_box(unknown_op), &[]);
        black_box(response["status"] == "error");
    });

    let missing_op = r#"{"id":1}"#;
    measure("handle_missing_op", 5_000, || {
        let response = handle(black_box(missing_op), &[]);
        black_box(response["status"] == "error");
    });

    let invalid_json = r#"{"op": "info", "#;
    measure("handle_invalid_json", 5_000, || {
        let response = handle(black_box(invalid_json), &[]);
        black_box(response["status"] == "error");
    });

    let info_request = r#"{"op":"info"}"#;
    measure("handle_info_without_load", 5_000, || {
        let response = handle(black_box(info_request), &[]);
        black_box(response["status"] == "error");
    });

    let patch_request = r#"{"op":"patch","address":"0x401000","nop":1}"#;
    measure("handle_patch_without_load", 5_000, || {
        let response = handle(black_box(patch_request), &[]);
        black_box(response["status"] == "error");
    });

    let db_request = r#"{"op":"db.bp","address":"0x401000"}"#;
    measure("handle_db_without_load", 5_000, || {
        let response = handle(black_box(db_request), &[]);
        black_box(response["status"] == "error");
    });

    let conflict_request = r#"{"op":"patch","address":"0x401000","bytes":"90","nop":1}"#;
    measure("handle_patch_conflict", 5_000, || {
        let response = handle(black_box(conflict_request), &[]);
        black_box(response["status"] == "error");
    });

    for &(size, iters) in &[(32usize, 5_000usize), (256, 2_000), (4_096, 200)] {
        let mut padded = String::with_capacity(size);
        padded.push_str(r#"{"op":"no_such_op"}"#);
        while padded.len() < size {
            padded.push(' ');
        }
        let name = format!("scaling_handle_unknown_req_n{size}");
        measure(&name, iters, || {
            let response = handle(black_box(padded.as_str()), &[]);
            black_box(response["status"] == "error");
        });
    }

    for &(op_len, iters) in &[(8usize, 5_000usize), (64, 2_000), (512, 500)] {
        let request = format!("{{\"op\":\"{}\"}}", "x".repeat(op_len));
        let name = format!("scaling_handle_error_echo_n{op_len}");
        measure(&name, iters, || {
            let response = handle(black_box(request.as_str()), &[]);
            black_box(response["status"] == "error");
        });
    }

    measure_alloc("alloc_handle_unknown_op", 2_000, || {
        black_box(handle(black_box(unknown_op), &[]));
    });
    measure_alloc("alloc_handle_invalid_json", 2_000, || {
        black_box(handle(black_box(invalid_json), &[]));
    });
    measure_alloc("alloc_handle_info_missing_load", 2_000, || {
        black_box(handle(black_box(info_request), &[]));
    });
    measure_alloc("alloc_handle_patch_conflict", 2_000, || {
        black_box(handle(black_box(conflict_request), &[]));
    });
}
