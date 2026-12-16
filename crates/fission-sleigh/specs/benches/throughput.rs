//! Microbenchmarks for `fission-sleigh-specs` manifest parsing, policy
//! checks, and pinned digest lookups (zero external deps/fixtures).
//!
//! Run with: `cargo bench --profile quick-release -p fission-sleigh-specs --bench throughput`

use fission_sleigh_specs::{
    imported_languages, is_compile_only_processor, is_executable_entry,
    is_promoted_imported_language, parse_digest_manifest, pinned_digests, COMPILE_ONLY_PROCESSORS,
    EXECUTABLE_IMPORTED_ENTRIES,
};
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
    // Warmup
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

fn synthetic_manifest(entries: usize) -> String {
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    (0..entries)
        .map(|i| format!("{digest}  bench/entry_{i}\n"))
        .collect()
}

fn main() {
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let manifest: String = (0..128)
        .map(|i| format!("{digest}  bench/entry_{i}\n"))
        .collect();
    measure("parse_digest_manifest_128", 300, || {
        let parsed = parse_digest_manifest(black_box(&manifest)).expect("synthetic manifest");
        black_box(parsed.len());
    });

    let digests = pinned_digests();
    measure("pinned_digests_lookup", 200_000, || {
        black_box(black_box(digests.get(black_box("x86/x86-64"))).is_some());
    });
    measure("pinned_digests_miss", 200_000, || {
        black_box(black_box(digests.get(black_box("bench/nonexistent"))).is_none());
    });

    let compile_only = COMPILE_ONLY_PROCESSORS
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .unwrap_or("MMIX");
    measure("is_compile_only_processor_hit", 20_000, || {
        black_box(is_compile_only_processor(black_box(compile_only)));
    });
    measure("is_compile_only_processor_miss", 20_000, || {
        black_box(is_compile_only_processor(black_box("bench_unknown")));
    });

    let imported_pair = EXECUTABLE_IMPORTED_ENTRIES
        .lines()
        .filter_map(|line| line.split('#').next())
        .map(str::trim)
        .find_map(|line| line.split_once('/'))
        .unwrap_or(("SH", "sh3_le"));
    measure("is_executable_entry_imported", 10_000, || {
        black_box(is_executable_entry(
            black_box(imported_pair.0),
            black_box(imported_pair.1),
        ));
    });
    measure("is_executable_entry_native", 20_000, || {
        black_box(is_executable_entry(black_box("x86"), black_box("x86-64")));
    });

    let language_id = imported_languages()
        .first()
        .map(|(id, _, _)| *id)
        .unwrap_or("x86:LE:64:default");
    measure("is_promoted_imported_language", 10_000, || {
        black_box(is_promoted_imported_language(black_box(language_id)));
    });

    for (entries, iters) in [(16usize, 2_000usize), (64, 1_000), (256, 500), (1024, 200)] {
        let scaled = synthetic_manifest(entries);
        let name = format!("scaling_parse_digest_manifest_n{entries}");
        measure(&name, iters, || {
            let parsed = parse_digest_manifest(black_box(&scaled)).expect("synthetic manifest");
            black_box(parsed.len());
        });
    }
    for (entries, iters) in [(16usize, 20_000usize), (64, 10_000), (256, 4_000)] {
        let name = format!("scaling_lookup_batch_n{entries}");
        measure(&name, iters, || {
            let mut acc = 0usize;
            for _ in 0..entries {
                acc += usize::from(digests.get(black_box("x86/x86-64")).is_some());
            }
            black_box(acc);
        });
    }

    let manifest_32 = synthetic_manifest(32);
    let manifest_256 = synthetic_manifest(256);
    let manifest_error = format!("{}  bad\n", "0".repeat(63));
    measure_alloc("alloc_parse_digest_manifest_32", 2_000, || {
        black_box(
            parse_digest_manifest(black_box(&manifest_32))
                .expect("manifest")
                .len(),
        );
    });
    measure_alloc("alloc_parse_digest_manifest_256", 500, || {
        black_box(
            parse_digest_manifest(black_box(&manifest_256))
                .expect("manifest")
                .len(),
        );
    });
    measure_alloc("alloc_parse_digest_manifest_err", 2_000, || {
        black_box(parse_digest_manifest(black_box(&manifest_error)).is_err());
    });
    measure_alloc("alloc_pinned_digests_lookup", 20_000, || {
        black_box(digests.get(black_box("x86/x86-64")).is_some());
    });
}
