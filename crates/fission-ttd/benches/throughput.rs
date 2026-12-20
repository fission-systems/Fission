//! Microbenchmarks for `fission-ttd` register state, snapshots, and recorder
//! primitives on synthetic in-code data (zero external deps/fixtures).
//!
//! Run with: `cargo bench --profile quick-release -p fission-ttd --bench throughput`

use fission_ttd::trace::{Trace, TraceView, TraceWriter};
use fission_ttd::{
    ExecutionSnapshot, MemoryDelta, RegisterState, ShadowDelta, TTDRecorder, aarch64_register_name,
    x86_64_register_name, x86_register_name,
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

fn registers(base: u64) -> RegisterState {
    let mut state = RegisterState::at(base);
    for (index, name) in [
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ]
    .into_iter()
    .enumerate()
    {
        state.set(name, base.wrapping_add(index as u64));
    }
    state.set_bytes("XMM0", &[0xabu8; 16]);
    state
}

fn register_state_with_count(count: usize) -> RegisterState {
    let mut state = RegisterState::at(0x401000);
    for index in 0..count {
        state.set(&format!("R{index}"), index as u64);
    }
    state
}

fn recorder_with_steps(count: usize) -> TTDRecorder {
    let mut recorder = TTDRecorder::with_max_snapshots(count + 64);
    recorder.start_recording();
    for step in 0..count as u64 {
        recorder.record_step_with_memory(
            step * 4,
            RegisterState::at(0x1000 + step * 4).with("RAX", step),
            0,
            vec![MemoryDelta::new(step * 8, vec![0u8; 8], vec![1u8; 8])],
            Vec::new(),
        );
    }
    recorder
}

fn main() {
    // Same validated input and CRC work in both paths; setup stays outside timing.
    for (size, iters) in [(4096usize, 100usize), (65536, 20), (1048576, 3)] {
        let mut writer = TraceWriter::new();
        writer.section(*b"DATA", &vec![0x5a; size]);
        let bytes = writer.finish();
        let owned = || {
            black_box(Trace::read(black_box(&bytes)).unwrap());
        };
        let borrowed = || {
            black_box(TraceView::read_view(black_box(&bytes)).unwrap());
        };
        measure(&format!("trace_owned_{size}"), iters, owned);
        measure(&format!("trace_view_{size}"), iters, borrowed);
        measure_alloc(&format!("alloc_trace_owned_{size}"), iters, owned);
        measure_alloc(&format!("alloc_trace_view_{size}"), iters, borrowed);
    }

    let state = registers(0x401000);
    measure("register_state_get_16", 1_000_000, || {
        black_box(state.get(black_box("R12")));
    });
    measure("register_state_clone_16_vec", 200_000, || {
        black_box(registers(0x401000));
    });
    let mut mutable_state = state.clone();
    measure("register_state_set_16_existing", 100_000, || {
        for i in 0..16u64 {
            mutable_state.set("RAX", i);
            mutable_state.set("RBX", i + 1);
            mutable_state.set("RCX", i + 2);
            mutable_state.set("RDX", i + 3);
        }
        black_box(mutable_state.len());
    });
    measure("register_state_heap_bytes", 500_000, || {
        black_box(state.heap_bytes());
    });
    measure("register_state_iter_sum", 200_000, || {
        let sum: u64 = state.iter().map(|(_, value)| value).sum();
        black_box(sum);
    });

    measure("register_name_lookup_tables", 200_000, || {
        let mut found = 0usize;
        for index in 0..34u32 {
            found += usize::from(x86_64_register_name(index).is_some());
            found += usize::from(x86_register_name(index).is_some());
            found += usize::from(aarch64_register_name(index).is_some());
        }
        black_box(found);
    });

    let mut snapshot = ExecutionSnapshot::new(7, state.clone(), 0);
    for i in 0..16u64 {
        snapshot.add_memory_delta(MemoryDelta::new(i * 8, vec![0u8; 8], vec![1u8; 8]));
        snapshot.add_shadow_delta(ShadowDelta {
            space_id: 3,
            address: i * 8,
            old_node: Some(i as u32),
            new_node: Some(i as u32 + 1),
        });
    }
    measure("snapshot_memory_usage_16_deltas", 500_000, || {
        black_box(snapshot.memory_usage());
    });
    measure("memory_delta_new_size", 500_000, || {
        let delta = MemoryDelta::new(
            black_box(0x2000),
            black_box(vec![0u8; 8]),
            black_box(vec![0xffu8; 8]),
        );
        black_box(delta.size());
    });

    let mut recorder = TTDRecorder::with_max_snapshots(512);
    recorder.start_recording();
    let mut next_step = 0u64;
    measure("recorder_record_step_evicting", 20_000, || {
        recorder.record_step(black_box(next_step), register_state_for_step(), 0);
        next_step = next_step.wrapping_add(1);
        black_box(recorder.snapshot_count());
    });

    let mut lookup_recorder = TTDRecorder::with_max_snapshots(1024);
    lookup_recorder.start_recording();
    for step in 0..256u64 {
        lookup_recorder.record_step(step * 4, registers(0x1000 + step), 0);
    }
    let mut lookup_index = 0u64;
    measure("recorder_get_snapshot_256", 500_000, || {
        let step = black_box((lookup_index % 256) * 4);
        lookup_index = lookup_index.wrapping_add(1);
        black_box(lookup_recorder.get_snapshot(step).is_some());
    });
    measure("recorder_snapshot_at_or_before", 500_000, || {
        let step = black_box(1000 + (lookup_index % 256) * 4);
        lookup_index = lookup_index.wrapping_add(1);
        black_box(lookup_recorder.snapshot_at_or_before(step).is_some());
    });
    measure("recorder_snapshot_at_or_after", 500_000, || {
        let step = black_box(1000 + (lookup_index % 256) * 4);
        lookup_index = lookup_index.wrapping_add(1);
        black_box(lookup_recorder.snapshot_at_or_after(step).is_some());
    });
    measure("recorder_stats_256", 20_000, || {
        black_box(lookup_recorder.stats());
    });
    measure("recorder_record_with_memory_1", 10_000, || {
        lookup_recorder.record_step_with_memory(
            black_box(lookup_index + 10_000),
            register_state_for_step(),
            0,
            vec![MemoryDelta::new(0x3000, vec![0u8; 8], vec![0x7fu8; 8])],
            vec![ShadowDelta {
                space_id: 3,
                address: 0x3000,
                old_node: None,
                new_node: Some(9),
            }],
        );
        lookup_index = lookup_index.wrapping_add(1);
        black_box(lookup_recorder.step_count());
    });

    for (count, iters) in [
        (4usize, 200_000usize),
        (16, 100_000),
        (64, 50_000),
        (256, 10_000),
    ] {
        let scaled = register_state_with_count(count);
        let name = format!("scaling_register_state_iter_n{count}");
        measure(&name, iters, || {
            let sum: u64 = scaled.iter().map(|(_, value)| value).sum();
            black_box(sum);
        });
    }
    for (count, iters) in [
        (4usize, 200_000usize),
        (16, 100_000),
        (64, 50_000),
        (256, 10_000),
    ] {
        let mut scaled = ExecutionSnapshot::new(0, RegisterState::at(0x1000), 0);
        for i in 0..count as u64 {
            scaled.add_memory_delta(MemoryDelta::new(i * 8, vec![0u8; 8], vec![1u8; 8]));
            scaled.add_shadow_delta(ShadowDelta {
                space_id: 3,
                address: i * 8,
                old_node: None,
                new_node: Some(i as u32),
            });
        }
        let name = format!("scaling_snapshot_memory_usage_deltas_n{count}");
        measure(&name, iters, || {
            black_box(scaled.memory_usage());
        });
    }
    for (count, iters) in [(64usize, 5_000usize), (256, 2_000), (1024, 500)] {
        let scaled = recorder_with_steps(count);
        let name = format!("scaling_recorder_stats_n{count}");
        measure(&name, iters, || {
            black_box(scaled.stats());
        });
    }

    measure_alloc("alloc_register_state_build_16", 2_000, || {
        let built = registers(black_box(0x401000));
        black_box(built.len());
    });
    measure_alloc("alloc_register_state_get_bytes", 20_000, || {
        black_box(state.get_bytes(black_box("XMM0")).is_some());
    });
    measure_alloc("alloc_memory_delta_new", 20_000, || {
        let delta = MemoryDelta::new(black_box(0x2000), vec![0u8; 8], vec![0xffu8; 8]);
        black_box(delta.size());
    });
    measure_alloc("alloc_recorder_stats_256", 2_000, || {
        black_box(lookup_recorder.stats());
    });
}

fn register_state_for_step() -> RegisterState {
    let mut state = RegisterState::at(0x1000);
    for (index, name) in [
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ]
    .into_iter()
    .enumerate()
    {
        state.set(name, index as u64);
    }
    state
}
