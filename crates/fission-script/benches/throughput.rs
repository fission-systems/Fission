//! Microbenchmarks for `fission-script`: Rhai compile-check and run paths over
//! a tiny synthetic `LoadedBinary`, binary-view helpers, and result JSON
//! serialization.
//!
//! Run with: `cargo bench --profile quick-release -p fission-script --bench throughput`

use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use fission_script::api::binary::{extract_ascii_strings, functions_array, strings_array};
use fission_script::{ScriptLimits, check_script, run_script};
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

fn synthetic_binary() -> LoadedBinary {
    synthetic_binary_with(128, 32)
}

fn synthetic_binary_with(string_count: usize, function_count: usize) -> LoadedBinary {
    let mut bytes = Vec::new();
    for i in 0..string_count {
        bytes.extend_from_slice(format!("benchmark_string_{i:03}_payload").as_bytes());
        bytes.push(0);
    }
    let size = bytes.len() as u64;
    let mut builder = LoadedBinaryBuilder::new("bench.bin".into(), DataBuffer::Heap(bytes))
        .format("ELF")
        .image_base(0x1000)
        .entry_point(0x1000)
        .is_64bit(false)
        .add_section(SectionInfo {
            name: ".rodata".into(),
            virtual_address: 0x1000,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        });
    for i in 0..function_count as u64 {
        builder = builder.add_function(FunctionInfo {
            name: format!("func_{i:02}"),
            address: 0x2000 + i * 0x20,
            size: 32,
            is_export: i % 3 == 0,
            is_import: i % 5 == 0,
            external_library: (i % 5 == 0).then(|| "libc.so".to_string()),
            ..Default::default()
        });
    }
    builder.build().expect("synthetic LoadedBinary")
}

fn main() {
    let binary = synthetic_binary();
    let limits = ScriptLimits::default();

    measure("check_script_let", 300, || {
        let _ = black_box(check_script(black_box("let x = 1;")));
    });

    measure("check_script_invalid_syntax", 300, || {
        let _ = black_box(check_script(black_box("let x = ")));
    });

    let emit_src = r#"emit(#{"kind": "note", "message": "hello"});"#;
    measure("run_script_emit", 150, || {
        black_box(run_script(
            &binary,
            black_box(emit_src),
            "bench.rhai",
            limits.clone(),
        ));
    });

    let query_src = r#"
        let fns = binary.functions();
        let sections = binary.sections();
        emit(#{kind: "counts", functions: fns.len(), sections: sections.len()});
    "#;
    measure("run_script_binary_views", 100, || {
        black_box(run_script(
            &binary,
            black_box(query_src),
            "bench.rhai",
            limits.clone(),
        ));
    });

    let mut data = Vec::new();
    for i in 0..128 {
        data.extend_from_slice(format!("benchmark_string_{i:03}_payload").as_bytes());
        data.push(0);
    }
    measure("extract_ascii_strings_128", 2_000, || {
        black_box(extract_ascii_strings(black_box(&data), 4));
    });

    measure("functions_array_32", 2_000, || {
        black_box(functions_array(black_box(&binary)));
    });

    measure("strings_array_128", 500, || {
        black_box(strings_array(black_box(&binary), 4));
    });

    let result = run_script(&binary, emit_src, "bench.rhai", limits.clone());
    measure("result_json_serialize", 5_000, || {
        black_box(serde_json::to_string(black_box(&result)).unwrap());
    });

    for &(lines, iters) in &[(1usize, 200usize), (16, 100), (64, 40)] {
        let mut source = String::new();
        for i in 0..lines {
            source.push_str(&format!("let v{i} = {i};\n"));
        }
        let name = format!("scaling_check_script_src_n{lines}");
        measure(&name, iters, || {
            let _ = black_box(check_script(black_box(source.as_str())));
        });
    }

    for &(count, iters) in &[(32usize, 2_000usize), (128, 1_000), (512, 500)] {
        let mut scaled_data = Vec::new();
        for i in 0..count {
            scaled_data.extend_from_slice(format!("benchmark_string_{i:03}_payload").as_bytes());
            scaled_data.push(0);
        }
        let name = format!("scaling_extract_ascii_strings_n{count}");
        measure(&name, iters, || {
            black_box(extract_ascii_strings(black_box(&scaled_data), 4));
        });
    }

    for &(count, iters) in &[(16usize, 1_000usize), (64, 500), (256, 200)] {
        let scaled_binary = synthetic_binary_with(128, count);
        let name = format!("scaling_functions_array_n{count}");
        measure(&name, iters, || {
            black_box(functions_array(black_box(&scaled_binary)));
        });
    }

    measure_alloc("alloc_check_script_let", 200, || {
        let _ = black_box(check_script(black_box("let x = 1;")));
    });
    measure_alloc("alloc_run_script_emit", 100, || {
        let _ = black_box(run_script(
            &binary,
            black_box(emit_src),
            "bench.rhai",
            limits.clone(),
        ));
    });
    measure_alloc("alloc_extract_ascii_strings_128", 500, || {
        black_box(extract_ascii_strings(black_box(&data), 4));
    });
    measure_alloc("alloc_functions_array_32", 500, || {
        black_box(functions_array(black_box(&binary)));
    });
}
