//! Microbenchmarks for `fission-sym`: simulation-state construction,
//! path-constraint accumulation, state cloning, and exploration-technique
//! stash routing on synthetic states (no files or external fixtures).
//!
//! Setup and teardown are outside the timed/allocation windows; see
//! [`measure_with_setup`] and [`measure_alloc_with_setup`].
//!
//! Run with: `cargo bench --profile quick-release -p fission-sym --bench throughput`

use fission_emulator::pcode::state::MachineState;
use fission_solver::SymExpr;
use fission_sym::exploration::{DFS, DirectedSearch, ExplorationTechnique};
use fission_sym::state::SimState;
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

fn report_timing(name: &str, iters: usize, samples_ns: &mut [u128]) {
    samples_ns.sort_unstable();
    let total_ns: u128 = samples_ns.iter().sum();
    let min_ns = samples_ns[0];
    let p50_ns = samples_ns[samples_ns.len() / 2];
    let p95_ns = samples_ns[(samples_ns.len() * 95) / 100];
    let mean_ns = total_ns / iters as u128;
    let ops_per_sec = if total_ns == 0 {
        0.0
    } else {
        (iters as f64) / (total_ns as f64 / 1_000_000_000.0)
    };
    println!(
        "{name:<38} iters={iters:<6} mean={mean_ns:>7}ns  p50={p50_ns:>7}ns  p95={p95_ns:>7}ns  min={min_ns:>7}ns  ({ops_per_sec:>10.1} ops/s)"
    );
}

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    for _ in 0..iters.min(50) {
        f();
    }
    let mut samples_ns = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
        black_box(());
    }
    report_timing(name, iters, &mut samples_ns);
}

/// Time only `f(&mut input)`; `setup` runs before the timer for every
/// iteration (and during warm-up), so fixture construction is excluded.
fn measure_with_setup<S>(
    name: &str,
    iters: usize,
    mut setup: impl FnMut() -> S,
    mut f: impl FnMut(&mut S),
) {
    for _ in 0..iters.min(50) {
        let mut input = setup();
        f(&mut input);
    }
    let mut samples_ns = Vec::with_capacity(iters);
    for _ in 0..iters {
        let mut input = setup();
        let start = Instant::now();
        f(&mut input);
        samples_ns.push(start.elapsed().as_nanos());
        black_box(input);
    }
    report_timing(name, iters, &mut samples_ns);
}

/// Count allocations only inside `f(&mut input)`; `setup` and the drop of
/// `input` happen outside the counter snapshots.
fn measure_alloc_with_setup<S>(
    name: &str,
    iters: usize,
    mut setup: impl FnMut() -> S,
    mut f: impl FnMut(&mut S),
) {
    for _ in 0..iters.min(20) {
        let mut input = setup();
        f(&mut input);
    }
    let mut calls = 0u128;
    let mut bytes = 0u128;
    let mut deallocs = 0u128;
    for _ in 0..iters {
        let mut input = setup();
        let c0 = ALLOC_CALLS.load(Ordering::Relaxed);
        let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
        let d0 = DEALLOC_CALLS.load(Ordering::Relaxed);
        f(&mut input);
        black_box(&input);
        calls += ALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(c0) as u128;
        bytes += ALLOC_BYTES.load(Ordering::Relaxed).saturating_sub(b0) as u128;
        deallocs += DEALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(d0) as u128;
        drop(input);
    }
    println!(
        "{name:<38} iters={iters:<6} allocs/op={:>8.2}  bytes/op={:>10.1}  deallocs/op={:>8.2}",
        calls as f64 / iters as f64,
        bytes as f64 / iters as f64,
        deallocs as f64 / iters as f64
    );
}

fn state_with_constraints(count: usize) -> SimState {
    let ms = MachineState::new();
    let mut state = SimState::new(0, 0x400000, ms.clone());
    for i in 0..count {
        let constraint = SymExpr::new_eq(
            SymExpr::new_var("path_input", 8),
            SymExpr::new_const(i as u64 & 0xff, 8),
        );
        state = state.with_constraint(constraint, i as u64 + 1, 0x400000 + i as u64, ms.clone());
    }
    state
}

fn stash_with(count: usize, target: u64) -> HashMap<String, Vec<SimState>> {
    let base = state_with_constraints(0);
    let mut active = Vec::with_capacity(count);
    for i in 0..count {
        let mut state = base.clone();
        state.pc = if i % 8 == 0 {
            target
        } else {
            target.wrapping_add((i as u64 % 32) * 4 + 4)
        };
        active.push(state);
    }
    let mut stashes = HashMap::new();
    stashes.insert("active".to_string(), active);
    stashes.insert("deferred".to_string(), Vec::new());
    stashes.insert("found".to_string(), Vec::new());
    stashes.insert("avoid".to_string(), Vec::new());
    stashes
}

fn main() {
    println!("fission-sym throughput (synthetic states)");
    for count in [1usize, 16, 64, 256] {
        measure(&format!("state_with_constraints/{count}"), 50, || {
            black_box(state_with_constraints(count));
        });
    }
    for count in [1usize, 64, 1024] {
        let state = state_with_constraints(count);
        measure_alloc_with_setup(
            &format!("SimState::clone/{count}"),
            200,
            || (),
            |_| {
                black_box(state.clone());
            },
        );
    }
    const TARGET: u64 = 0x4000a2;
    let mut directed = DirectedSearch::new(TARGET, vec![TARGET.wrapping_sub(4)]);
    let mut dfs = DFS;
    for count in [8usize, 64, 256] {
        measure_with_setup(
            &format!("DirectedSearch::step/{count}"),
            200,
            || stash_with(count, TARGET),
            |stashes| directed.step(black_box(stashes)),
        );
        measure_with_setup(
            &format!("DFS::step/{count}"),
            200,
            || stash_with(count, TARGET),
            |stashes| dfs.step(black_box(stashes)),
        );
    }
    measure_alloc_with_setup(
        "DirectedSearch::step/64",
        200,
        || stash_with(64, TARGET),
        |stashes| directed.step(stashes),
    );
}
