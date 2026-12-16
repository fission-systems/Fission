//! Microbenchmarks for `fission-fuzz` RNG, mutation, edge coverage, cmp-log,
//! and helper parsing on synthetic in-code data (zero external deps/fixtures).
//!
//! Run with: `cargo bench --profile quick-release -p fission-fuzz --bench throughput`

use fission_emulator::Observer;
use fission_fuzz::coverage::{CmpLogObserver, EdgeObserver, GlobalCoverage, bucket};
use fission_fuzz::mutate::{havoc, random_input};
use fission_fuzz::parse_u64;
use fission_fuzz::rng::Rng;
use fission_fuzz::winpe::{ForwardTarget, parse_forwarder};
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
    let mut rng = Rng::new(0x1234_5678_9abc_def0);
    measure("rng_seed_and_next", 200_000, || {
        let mut local = Rng::new(black_box(42));
        black_box(local.next_u64());
    });
    measure("rng_next_u64", 2_000_000, || {
        black_box(rng.next_u64());
    });
    measure("rng_below_4096", 1_000_000, || {
        black_box(rng.below(black_box(4096)));
    });
    measure("rng_byte", 1_000_000, || {
        black_box(rng.byte());
    });

    let dictionary = vec![
        b"MZ".to_vec(),
        b"PE\0\0".to_vec(),
        b"0xdeadbeef".to_vec(),
        b"\xff\x00\xff\x00".to_vec(),
    ];
    let corpus = vec![
        b"seed one".to_vec(),
        b"\x7fELF\x02\x01\x01\x00".to_vec(),
        b"another seed input".to_vec(),
        vec![0u8; 16],
    ];
    let base = b"seed input for mutation benchmark".to_vec();
    measure("mutate_havoc_small", 10_000, || {
        let mut input = base.clone();
        havoc(&mut rng, &mut input, 128, &dictionary, &corpus);
        black_box(input.len());
    });
    measure("mutate_random_input_64", 100_000, || {
        let input = random_input(&mut rng, 64);
        black_box(input.len());
    });

    let pcs: Vec<u64> = (0..64u64).map(|i| 0x401000 + (i % 8) * 16).collect();
    let mut observer = EdgeObserver::new(16);
    measure("edge_observer_reset_on_block_64", 20_000, || {
        observer.reset();
        for &pc in &pcs {
            observer.on_block(black_box(pc));
        }
        black_box(observer.blocks);
    });
    observer.reset();
    for &pc in &pcs {
        observer.on_block(pc);
    }
    measure("edge_observer_trail_64", 100_000, || {
        black_box(observer.trail().len());
    });
    measure("edge_observer_edges_sum", 100_000, || {
        let sum: u32 = observer
            .edges()
            .map(|(index, bit)| index ^ u32::from(bit))
            .sum();
        black_box(sum);
    });

    let mut global = GlobalCoverage::new(observer.map_size());
    let initial = global.merge(&observer);
    assert!(initial.is_new());
    measure("global_coverage_merge_64", 20_000, || {
        black_box(global.merge(&observer));
    });

    let mut cmplog = CmpLogObserver::new();
    cmplog.active = true;
    measure("cmplog_record_32_and_take", 10_000, || {
        cmplog.take();
        for i in 0..32u64 {
            cmplog.on_cmp(0x401000, 8, i, i.wrapping_mul(3).wrapping_add(1));
        }
        black_box(cmplog.take().len());
    });

    measure("bucket_classify", 1_000_000, || {
        black_box(bucket(black_box(37)));
    });

    measure("parse_u64_decimal", 200_000, || {
        black_box(parse_u64(black_box("123456789012345")).expect("decimal u64"));
    });
    measure("parse_u64_hex", 200_000, || {
        black_box(parse_u64(black_box("0x1f3a4b5c6d7e8f90")).expect("hex u64"));
    });
    measure("parse_forwarder_name", 300_000, || {
        let parsed = parse_forwarder(black_box("KERNEL32.HeapAlloc")).expect("forwarder");
        black_box(parsed.0.len());
    });
    measure("parse_forwarder_ordinal", 300_000, || {
        let parsed = parse_forwarder(black_box("NTDLL.#12")).expect("forwarder");
        black_box(matches!(parsed.1, ForwardTarget::Ordinal(12)));
    });

    for (size, iters) in [(32usize, 20_000usize), (128, 8_000), (512, 2_000)] {
        let base: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(17)).collect();
        let max_len = size * 2;
        let mut input = Vec::with_capacity(max_len);
        let name = format!("scaling_mutate_havoc_buffer_n{size}");
        measure(&name, iters, || {
            input.clear();
            input.extend_from_slice(&base);
            havoc(&mut rng, &mut input, max_len, &dictionary, &corpus);
            black_box(input.len());
        });
    }
    for (size, iters) in [(16usize, 100_000usize), (128, 50_000), (1024, 10_000)] {
        let name = format!("scaling_random_input_n{size}");
        measure(&name, iters, || {
            let input = random_input(&mut rng, black_box(size));
            black_box(input.len());
        });
    }
    for (count, iters) in [(64usize, 20_000usize), (256, 8_000), (1024, 2_000)] {
        let pc_list: Vec<u64> = (0..count as u64)
            .map(|i| 0x401000 + ((i * 37) % 4096) * 2)
            .collect();
        let mut scaled_observer = EdgeObserver::new(16);
        let name = format!("scaling_edge_observer_blocks_n{count}");
        measure(&name, iters, || {
            scaled_observer.reset();
            for &pc in &pc_list {
                scaled_observer.on_block(black_box(pc));
            }
            black_box(scaled_observer.blocks);
        });
    }
    for (count, iters) in [(8usize, 50_000usize), (64, 10_000), (512, 2_000)] {
        let name = format!("scaling_rng_next_batch_n{count}");
        measure(&name, iters, || {
            let mut acc = 0u64;
            for _ in 0..count {
                acc ^= rng.next_u64();
            }
            black_box(acc);
        });
    }

    let mut alloc_input = Vec::with_capacity(128);
    let alloc_base = b"seed input for mutation benchmark".to_vec();
    measure_alloc("alloc_mutate_havoc_small", 5_000, || {
        alloc_input.clear();
        alloc_input.extend_from_slice(&alloc_base);
        havoc(&mut rng, &mut alloc_input, 128, &dictionary, &corpus);
        black_box(alloc_input.len());
    });
    measure_alloc("alloc_random_input_64", 10_000, || {
        let input = random_input(&mut rng, 64);
        black_box(input.len());
    });
    measure_alloc("alloc_edge_observer_trail_64", 20_000, || {
        let trail = observer.trail();
        black_box(trail.len());
    });
    measure_alloc("alloc_global_coverage_new_4096", 5_000, || {
        let coverage = GlobalCoverage::new(black_box(4096));
        black_box(coverage.edges());
    });
}
