//! Microbenchmarks for `fission-analysis-db` publication, queries, deltas and
//! invalidation tokens on a small synthetic program snapshot (zero external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-analysis-db --bench analysis_db_bench`

use fission_analysis_db::{
    FunctionId, InvalidationPolicy, ProgramSnapshotBuilder, ProgramSnapshotDelta,
    RevisionedAddressResolver,
};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, RelocationEntry};
use fission_loader::{FunctionInfo, LoadedBinary, SectionInfo};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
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

const BASE: u64 = 0x40_0000;
const STRIDE: u64 = 0x40;

fn synthetic_binary(functions: usize, blocks: usize) -> LoadedBinary {
    let per_block = functions.div_ceil(blocks).max(1) as u64;
    let block_span = per_block * STRIDE;
    let sections = (0..blocks).map(|index| SectionInfo {
        name: format!(".text{index}"),
        virtual_address: BASE + index as u64 * block_span,
        virtual_size: block_span,
        file_offset: 0x400 + index as u64 * block_span,
        file_size: block_span,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    });
    let data_base = BASE + blocks as u64 * block_span;
    let data_span = (functions as u64 / 2 + 1) * 8;
    let data_section = SectionInfo {
        name: ".data".into(),
        virtual_address: data_base,
        virtual_size: data_span,
        file_offset: 0x400 + blocks as u64 * block_span,
        file_size: data_span,
        is_executable: false,
        is_readable: true,
        is_writable: true,
    };
    let function_rows = (0..functions).map(|index| {
        let entry = BASE + index as u64 * STRIDE;
        // Mix ordinary functions with zero-sized aliases and with ranges that
        // nest a neighbour, so the interval index sees overlaps.
        let size = match index % 17 {
            0 => 0,
            5 if index + 1 < functions && (index + 1) as u64 % per_block != 0 => 2 * STRIDE,
            _ => STRIDE - 0x10,
        };
        FunctionInfo {
            name: format!("fn_{index:08}"),
            address: entry,
            size,
            origin: Some("symbol_table".into()),
            ..FunctionInfo::default()
        }
    });
    let mut globals = HashMap::new();
    let mut global_sizes = HashMap::new();
    let mut relocations = Vec::new();
    for index in 0..functions / 2 {
        let address = data_base + index as u64 * 8;
        let name = format!("g_{index:08}");
        globals.insert(address, name.clone());
        global_sizes.insert(address, 8);
        relocations.push(RelocationEntry {
            address,
            r_type: 1,
            size: 8,
            addend: 0,
            symbol_name: Some(name),
            symbol_address: Some(address),
        });
    }
    LoadedBinaryBuilder::new("bench.bin".into(), DataBuffer::Heap(vec![0; 64]))
        .format("ELF")
        .image_base(BASE)
        .entry_point(BASE)
        .is_64bit(true)
        .add_sections(sections)
        .add_section(data_section)
        .add_functions(function_rows)
        .add_global_symbols(globals)
        .add_global_symbol_sizes(global_sizes)
        .add_relocations(relocations)
        .build()
        .expect("synthetic binary builds")
}

fn main() {
    let binary = synthetic_binary(512, 8);
    let staged = ProgramSnapshotBuilder::from_loaded_binary(&binary);
    let snapshot = staged.clone().build().expect("synthetic snapshot is valid");
    let hit_addr = BASE + 37 * STRIDE + 0x8;
    let miss_addr = BASE - 0x1000;

    measure("snapshot_publish_512_fns", 100, || {
        let published = staged.clone().build();
        black_box(
            published
                .expect("synthetic snapshot is valid")
                .functions()
                .len(),
        );
    });

    measure("snapshot_integrity_report", 500, || {
        black_box(snapshot.integrity_report());
    });

    measure("snapshot_fact_inventory", 1_000, || {
        black_box(snapshot.fact_inventory());
    });

    measure("snapshot_function_at_hit", 50_000, || {
        black_box(snapshot.function_at(black_box(BASE + 5 * STRIDE)).is_some());
    });

    measure("snapshot_function_containing_hit", 50_000, || {
        black_box(snapshot.function_containing(black_box(hit_addr)).is_some());
    });

    measure("snapshot_function_containing_miss", 50_000, || {
        black_box(snapshot.function_containing(black_box(miss_addr)).is_none());
    });

    measure("snapshot_memory_block_containing", 50_000, || {
        black_box(
            snapshot
                .memory_block_containing(black_box(hit_addr))
                .is_some(),
        );
    });

    let target = snapshot.functions()[1].clone();
    let delta = ProgramSnapshotDelta::UpdateFunctionRange {
        id: FunctionId(1),
        entry: target.entry,
        size: target.size / 2,
    };
    measure("snapshot_apply_delta_1_op", 200, || {
        let updated = snapshot.apply_deltas([delta.clone()]);
        black_box(updated.expect("delta applies").functions().len());
    });

    let resolver = RevisionedAddressResolver::new(
        snapshot.clone(),
        InvalidationPolicy::IntervalAndNegativeAware,
    );
    measure("resolver_pin_view", 100_000, || {
        let view = resolver.pin_read_view();
        black_box(view.stamp().generation);
    });
    let view = resolver.pin_read_view();
    measure("view_query_function_containing", 50_000, || {
        let (func, token) = view.query_function_containing(black_box(hit_addr));
        black_box((func.is_some(), token.is_complete()));
    });
    measure("view_compute_address_resolution", 20_000, || {
        let computation = view.compute_address_resolution(black_box(hit_addr), || false);
        black_box(computation.dependencies.len());
    });
    let token = view.query_function_containing(hit_addr).1;
    let footprint = fission_analysis_db::DeltaFootprint::from_deltas(
        &snapshot,
        std::slice::from_ref(&delta),
        0,
        1,
    );
    measure("footprint_from_deltas_1_op", 20_000, || {
        black_box(fission_analysis_db::DeltaFootprint::from_deltas(
            black_box(&snapshot),
            std::slice::from_ref(black_box(&delta)),
            0,
            1,
        ));
    });
    measure("token_invalidated_by_footprint", 200_000, || {
        black_box(token.is_invalidated_by_footprint(black_box(&footprint)));
    });

    for (functions, iters) in [(32usize, 500usize), (128, 300), (512, 100)] {
        let binary = synthetic_binary(functions, 8);
        let staged = ProgramSnapshotBuilder::from_loaded_binary(&binary);
        let name = format!("scaling_snapshot_publish_n{functions}");
        measure(&name, iters, || {
            let published = staged.clone().build();
            black_box(
                published
                    .expect("synthetic snapshot is valid")
                    .functions()
                    .len(),
            );
        });
        let published = staged.clone().build().expect("synthetic snapshot is valid");
        let hit = BASE + 5 * STRIDE;
        let query_name = format!("scaling_function_containing_n{functions}");
        let query_iters = match functions {
            32 => 50_000,
            128 => 30_000,
            _ => 10_000,
        };
        measure(&query_name, query_iters, || {
            black_box(published.function_containing(black_box(hit)).is_some());
        });
    }

    measure_alloc("alloc_snapshot_publish_512_fns", 50, || {
        let published = staged.clone().build();
        black_box(
            published
                .expect("synthetic snapshot is valid")
                .functions()
                .len(),
        );
    });
    measure_alloc("alloc_snapshot_integrity_report", 500, || {
        black_box(snapshot.integrity_report());
    });
    measure_alloc("alloc_snapshot_apply_delta_1_op", 100, || {
        let updated = snapshot.apply_deltas([delta.clone()]);
        black_box(updated.expect("delta applies").functions().len());
    });
    measure_alloc("alloc_view_compute_address_resolution", 500, || {
        let computation = view.compute_address_resolution(black_box(hit_addr), || false);
        black_box(computation.dependencies.len());
    });
    black_box(view.stamp().generation);
}
