//! Microbenchmarks for `fission-dynamic`: runtime status serialization,
//! instruction decoding through Sleigh, and debug session JSON formatting.
//!
//! Run with: `cargo bench --profile quick-release -p fission-dynamic --bench throughput`

use fission_dynamic::debug::session_json::{event_json, registers_json};
use fission_dynamic::debug::types::{DebugEvent, RegisterState};
use fission_dynamic::decode::{InstructionDecoder, SleighDecoder};
use fission_dynamic::runtime_status;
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
    measure("runtime_status_serialize", 20_000, || {
        black_box(serde_json::to_string(&runtime_status()).unwrap());
    });

    let decoder = SleighDecoder::new("x86-64").expect("x86-64 Sleigh decoder");
    let call_bytes = [0xE8, 0x10, 0x00, 0x00, 0x00, 0x90];
    measure("sleigh_decode_one_call", 2_000, || {
        let insn = decoder
            .decode_one(black_box(&call_bytes), 0x401000)
            .expect("decode call");
        black_box(insn.text());
    });

    let window_bytes = [0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3];
    measure("sleigh_decode_window_8", 2_000, || {
        black_box(
            decoder
                .decode_window(black_box(&window_bytes), 0x401000, 8)
                .expect("decode window"),
        );
    });

    let mut regs = RegisterState::at(0x401000);
    for (i, name) in [
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ]
    .iter()
    .enumerate()
    {
        regs.set(name, 0x1000 + i as u64 * 0x37);
    }
    measure("registers_json_17", 20_000, || {
        black_box(registers_json(black_box(&regs)));
    });

    let event = DebugEvent::BreakpointHit {
        address: 0x401234,
        thread_id: 1,
    };
    measure("event_json_breakpoint", 50_000, || {
        black_box(event_json(black_box(&event)));
    });

    for &(size, iters) in &[(1usize, 2_000usize), (8, 2_000), (32, 1_000), (64, 500)] {
        let scaled_bytes = vec![0x90u8; size];
        let name = format!("scaling_decode_window_n{size}");
        measure(&name, iters, || {
            black_box(
                decoder
                    .decode_window(black_box(&scaled_bytes), 0x401000, size)
                    .expect("decode scaled window"),
            );
        });
    }

    for &(count, iters) in &[(4usize, 5_000usize), (16, 3_000), (64, 1_000)] {
        let mut scaled_regs = RegisterState::at(0x401000);
        for i in 0..count {
            scaled_regs.set(&format!("R{i}"), 0x1000 + i as u64 * 0x37);
        }
        let name = format!("scaling_registers_json_n{count}");
        measure(&name, iters, || {
            black_box(registers_json(black_box(&scaled_regs)));
        });
    }

    measure_alloc("alloc_runtime_status_serialize", 2_000, || {
        black_box(serde_json::to_string(&runtime_status()).unwrap());
    });
    measure_alloc("alloc_sleigh_decode_one_call", 500, || {
        let insn = decoder
            .decode_one(black_box(&call_bytes), 0x401000)
            .expect("decode call");
        black_box(insn.text());
    });
    measure_alloc("alloc_sleigh_decode_window_8", 500, || {
        black_box(
            decoder
                .decode_window(black_box(&window_bytes), 0x401000, 8)
                .expect("decode window"),
        );
    });
    measure_alloc("alloc_registers_json_17", 1_000, || {
        black_box(registers_json(black_box(&regs)));
    });
}
