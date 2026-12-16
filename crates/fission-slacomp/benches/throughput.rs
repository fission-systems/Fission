//! Microbenchmarks for `fission-slacomp` compiling tiny in-memory `.slaspec`
//! sources through the public reader API (zero external deps/fixtures).
//!
//! Run with: `cargo bench --profile quick-release -p fission-slacomp --bench throughput`

use fission_slacomp::{compile_slaspec_stream_with_reader, compile_slaspec_with_reader};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::path::Path;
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

static SCALING_SPEC: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

const VALID_SPEC: &[u8] = b"define endian=little;\n\
define alignment=1;\n\
define space ram type=ram_space size=4 default;\n\
define space register type=register_space size=4;\n\
define register offset=0 size=4 [ r0 r1 r2 r3 ];\n\
define token instr (8) op=(0,7);\n\
:nop is op=0 {}\n";

const INVALID_SPEC: &[u8] = b"define endian=little;\n\
define alignment=1;\n\
define space ram type=ram_space size=4 default;\n\
define space register type=register_space size=4;\n\
define register offset=0 size=4 [ r0 r1 r2 r3 ];\n\
define token instr (8) op=(0,7);\n\
:mov r0, \n";

fn valid_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    Ok(VALID_SPEC.to_vec())
}

fn invalid_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    Ok(INVALID_SPEC.to_vec())
}

fn scaling_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    Ok(SCALING_SPEC.lock().expect("scaling spec lock").clone())
}

fn synthetic_slaspec(extra_defines: usize) -> String {
    let mut source = String::from(
        "define endian=little;\n\
         define alignment=1;\n\
         define space ram type=ram_space size=4 default;\n\
         define space register type=register_space size=4;\n\
         define register offset=0 size=4 [ r0 r1 r2 r3 ];\n\
         define token instr (8) op=(0,7);\n",
    );
    for i in 0..extra_defines {
        source.push_str(&format!("@define BENCH_{i} {i}\n"));
    }
    source.push_str(":nop is op=0 {}\n");
    source
}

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
    let valid_path = Path::new("/spec/bench.slaspec");
    let invalid_path = Path::new("/spec/bench_invalid.slaspec");

    measure("compile_tiny_slaspec_image", 100, || {
        let (image, diagnostics) = compile_slaspec_with_reader(black_box(valid_path), valid_reader)
            .expect("synthetic spec compiles");
        black_box((image.len(), diagnostics.len()));
    });

    measure("compile_tiny_slaspec_stream", 100, || {
        let stream = compile_slaspec_stream_with_reader(black_box(valid_path), Some(valid_reader))
            .expect("synthetic spec stream compiles");
        black_box(stream.len());
    });

    measure("compile_malformed_slaspec", 500, || {
        let result = compile_slaspec_with_reader(black_box(invalid_path), invalid_reader);
        black_box(result.is_err());
    });

    let scaling_path = Path::new("/spec/scaling.slaspec");
    for (defines, iters) in [(16usize, 200usize), (64, 150), (256, 80), (1024, 30)] {
        *SCALING_SPEC.lock().expect("scaling spec lock") = synthetic_slaspec(defines).into_bytes();
        let image_name = format!("scaling_compile_slaspec_n{defines}");
        measure(&image_name, iters, || {
            let (image, diagnostics) =
                compile_slaspec_with_reader(black_box(scaling_path), scaling_reader)
                    .expect("scaled synthetic spec compiles");
            black_box((image.len(), diagnostics.len()));
        });
        let stream_name = format!("scaling_compile_slaspec_stream_n{defines}");
        measure(&stream_name, iters, || {
            let stream =
                compile_slaspec_stream_with_reader(black_box(scaling_path), Some(scaling_reader))
                    .expect("scaled synthetic spec stream compiles");
            black_box(stream.len());
        });
    }

    measure_alloc("alloc_compile_tiny_image", 200, || {
        let (image, diagnostics) = compile_slaspec_with_reader(black_box(valid_path), valid_reader)
            .expect("synthetic spec compiles");
        black_box((image.len(), diagnostics.len()));
    });
    measure_alloc("alloc_compile_tiny_stream", 200, || {
        let stream = compile_slaspec_stream_with_reader(black_box(valid_path), Some(valid_reader))
            .expect("synthetic spec stream compiles");
        black_box(stream.len());
    });
    measure_alloc("alloc_compile_malformed", 500, || {
        let result = compile_slaspec_with_reader(black_box(invalid_path), invalid_reader);
        black_box(result.is_err());
    });
}
