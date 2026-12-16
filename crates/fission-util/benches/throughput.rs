//! Microbenchmarks for `fission-util` hashing, hex encoding and LRU cache.
//!
//! Run with: `cargo bench --profile quick-release -p fission-util --bench throughput`

use fission_util::{blake3, hex, lru::LruCache, sha256};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::num::NonZeroUsize;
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
    let input_4k: Vec<u8> = (0..4096).map(|i| (i * 31 % 251) as u8).collect();
    let input_1k: Vec<u8> = (0..1024).map(|i| (i * 17 % 251) as u8).collect();
    let hex_input: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();

    measure("sha256_4k", 5_000, || {
        black_box(sha256::sha256(black_box(&input_4k)));
    });
    measure("blake3_hash_4k", 5_000, || {
        black_box(blake3::hash(black_box(&input_4k)));
    });
    measure("blake3_hasher_update_1k", 5_000, || {
        let mut h = blake3::Hasher::new();
        h.update(black_box(&input_1k));
        black_box(h.finalize());
    });
    measure("blake3_to_hex", 20_000, || {
        let hash = blake3::hash(black_box(&input_1k));
        black_box(hash.to_hex());
    });
    measure("hex_to_hex_1k", 20_000, || {
        black_box(hex::to_hex(black_box(&hex_input)));
    });

    let cap = NonZeroUsize::new(256).unwrap();
    let mut lru: LruCache<u64, Vec<u8>> = LruCache::new(cap);
    for i in 0..256u64 {
        lru.put(i, vec![i as u8; 32]);
    }
    measure("lru_get_hit", 50_000, || {
        for i in 0..8u64 {
            black_box(lru.get(black_box(&(i * 17 % 256))).map(|v| v.len()));
        }
    });

    let mut lru_put: LruCache<u64, u64> = LruCache::new(cap);
    for i in 0..256u64 {
        lru_put.put(i, i);
    }
    measure("lru_put_evict_8", 20_000, || {
        for i in 0..8u64 {
            black_box(lru_put.put(black_box(256 + i), i));
        }
    });

    for (len, iters) in [
        (1024usize, 2_000usize),
        (4096, 800),
        (16384, 200),
        (65536, 50),
    ] {
        let input: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let name = format!("scaling_sha256_n{len}");
        measure(&name, iters, || {
            black_box(sha256::sha256(black_box(&input)));
        });
    }
    for (len, iters) in [(1024usize, 5_000usize), (4096, 2_000), (16384, 500)] {
        let input: Vec<u8> = (0..len).map(|i| (i * 17 % 251) as u8).collect();
        let name = format!("scaling_blake3_hash_n{len}");
        measure(&name, iters, || {
            black_box(blake3::hash(black_box(&input)));
        });
    }
    for (len, iters) in [(256usize, 20_000usize), (1024, 10_000), (4096, 4_000)] {
        let input: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
        let name = format!("scaling_hex_encode_n{len}");
        measure(&name, iters, || {
            black_box(hex::to_hex(black_box(&input)));
        });
    }

    measure_alloc("alloc_hex_encode_1k", 5_000, || {
        black_box(hex::to_hex(black_box(&hex_input)));
    });
    measure_alloc("alloc_blake3_hash_to_hex", 5_000, || {
        let hash = blake3::hash(black_box(&input_1k));
        black_box(hash.to_hex());
    });
    measure_alloc("alloc_sha256_4k", 2_000, || {
        black_box(sha256::sha256(black_box(&input_4k)));
    });
    measure_alloc("alloc_lru_get_hit", 10_000, || {
        for i in 0..8u64 {
            black_box(lru.get(black_box(&(i * 17 % 256))).map(|v| v.len()));
        }
    });
}
