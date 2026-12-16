//! Microbenchmarks for `fission-cli`: pure CLI argument/address parsing,
//! contract error classification and registry lookup, terminal-output
//! escaping, build identity, and one-shot JSON response helpers over a tiny
//! synthetic binary.
//!
//! Run with: `cargo bench --profile quick-release -p fission-cli --bench throughput`

use fission_cli::cli::build_identity::long_version;
use fission_cli::cli::contract::{ERROR_CODES, classify_error};
use fission_cli::cli::oneshot::{
    build_functions_response, function_info_to_fn_entry, to_disasm_response,
};
use fission_cli::cli::output::escape_for_terminal;
use fission_cli::cli::parse_hex_address;
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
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

fn synthetic_binary() -> LoadedBinary {
    let data = vec![0x90; 0x1000];
    let mut builder = LoadedBinaryBuilder::new("bench.bin".into(), DataBuffer::Heap(data))
        .format("ELF")
        .image_base(0x401000)
        .entry_point(0x401000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        });
    for i in 0..64u64 {
        builder = builder.add_function(FunctionInfo {
            name: format!("func_{i:02}"),
            address: 0x401000 + i * 0x20,
            size: 0x20,
            is_export: i % 4 == 0,
            is_import: false,
            ..Default::default()
        });
    }
    builder.build().expect("synthetic LoadedBinary")
}

fn synthetic_binary_with(function_count: usize) -> LoadedBinary {
    let text_size = 0x1000 + function_count * 0x20;
    let data = vec![0x90; text_size];
    let mut builder = LoadedBinaryBuilder::new("bench.bin".into(), DataBuffer::Heap(data))
        .format("ELF")
        .image_base(0x401000)
        .entry_point(0x401000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: 0x401000,
            virtual_size: text_size as u64,
            file_offset: 0,
            file_size: text_size as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        });
    for i in 0..function_count as u64 {
        builder = builder.add_function(FunctionInfo {
            name: format!("func_{i:02}"),
            address: 0x401000 + i * 0x20,
            size: 0x20,
            is_export: i % 4 == 0,
            is_import: false,
            ..Default::default()
        });
    }
    builder.build().expect("synthetic LoadedBinary")
}

fn main() {
    measure("parse_hex_address", 50_000, || {
        black_box(parse_hex_address(black_box("0x401234")).unwrap());
    });

    let err = anyhow::anyhow!("input file is not a supported executable format");
    measure("classify_error_message", 50_000, || {
        black_box(classify_error(black_box(&err)));
    });

    measure("error_registry_lookup", 50_000, || {
        let info = ERROR_CODES
            .iter()
            .find(|info| info.code == black_box("input_not_found"))
            .unwrap();
        black_box((info.kind.exit_code(), info.retryable));
    });

    let plain = "plain source symbol name";
    measure("escape_for_terminal_fast", 50_000, || {
        black_box(escape_for_terminal(black_box(plain)));
    });

    let hostile = "line\nwith\x1b[31mred\u{202e}bidi\\slash";
    measure("escape_for_terminal_slow", 50_000, || {
        black_box(escape_for_terminal(black_box(hostile)));
    });

    let _ = long_version();
    measure("build_identity_long_version", 50_000, || {
        black_box(long_version());
    });

    let binary = synthetic_binary();
    let function = FunctionInfo {
        name: "func_07".into(),
        address: 0x4010e0,
        size: 0x20,
        is_export: true,
        is_import: false,
        ..Default::default()
    };
    measure("function_info_to_fn_entry", 50_000, || {
        black_box(function_info_to_fn_entry(black_box(&function)));
    });

    measure("build_functions_response_64", 2_000, || {
        black_box(build_functions_response(black_box(&binary), false));
    });

    let response = build_functions_response(&binary, false);
    measure("functions_response_json_64", 1_000, || {
        black_box(serde_json::to_string(black_box(&response)).unwrap());
    });

    let rows: Vec<(u64, String, String, String)> = (0..32u64)
        .map(|i| {
            (
                0x401000 + i * 4,
                "90000000".to_string(),
                format!("nop + 0x{i:x}"),
                if i % 4 == 0 {
                    format!("func_{:02}", i / 4)
                } else {
                    String::new()
                },
            )
        })
        .collect();
    measure("to_disasm_response_32", 2_000, || {
        black_box(to_disasm_response(black_box(&rows)));
    });

    for &(size, iters) in &[(32usize, 20_000usize), (256, 5_000), (2_048, 1_000)] {
        let mut scaled_text = "x".repeat(size - 1);
        scaled_text.push('\n');
        let name = format!("scaling_escape_terminal_n{size}");
        measure(&name, iters, || {
            black_box(escape_for_terminal(black_box(&scaled_text)));
        });
    }

    for &(count, iters) in &[(16usize, 3_000usize), (64, 1_500), (256, 500)] {
        let scaled_binary = synthetic_binary_with(count);
        let name = format!("scaling_build_functions_response_n{count}");
        measure(&name, iters, || {
            black_box(build_functions_response(black_box(&scaled_binary), false));
        });
    }

    for &(count, iters) in &[(16usize, 2_000usize), (64, 1_000), (256, 300)] {
        let scaled_binary = synthetic_binary_with(count);
        let scaled_response = build_functions_response(&scaled_binary, false);
        let name = format!("scaling_functions_json_n{count}");
        measure(&name, iters, || {
            black_box(serde_json::to_string(black_box(&scaled_response)).unwrap());
        });
    }

    for &(count, iters) in &[(8usize, 3_000usize), (32, 1_500), (128, 500)] {
        let scaled_rows: Vec<(u64, String, String, String)> = (0..count as u64)
            .map(|i| {
                (
                    0x401000 + i * 4,
                    "90000000".to_string(),
                    format!("nop + 0x{i:x}"),
                    if i % 4 == 0 {
                        format!("func_{:02}", i / 4)
                    } else {
                        String::new()
                    },
                )
            })
            .collect();
        let name = format!("scaling_to_disasm_rows_n{count}");
        measure(&name, iters, || {
            black_box(to_disasm_response(black_box(&scaled_rows)));
        });
    }

    measure_alloc("alloc_escape_terminal_slow", 5_000, || {
        black_box(escape_for_terminal(black_box(hostile)));
    });
    measure_alloc("alloc_function_info_entry", 2_000, || {
        black_box(function_info_to_fn_entry(black_box(&function)));
    });
    measure_alloc("alloc_build_functions_64", 500, || {
        black_box(build_functions_response(black_box(&binary), false));
    });
    measure_alloc("alloc_functions_json_64", 500, || {
        black_box(serde_json::to_string(black_box(&response)).unwrap());
    });
}
