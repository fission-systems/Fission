//! Microbenchmarks for `fission-project` JSON round-trips, apply, history and
//! signature syntax.
//!
//! Run with: `cargo bench --profile quick-release -p fission-project --bench throughput`

use fission_loader::FunctionInfo;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
use fission_project::signature_syntax::{parse as parse_signature, render as render_signature};
use fission_project::{Comment, EditHistory, Param, Project, ProjectLimits, Signature, Watch};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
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

fn sample_project() -> Project {
    sample_project_entries(64)
}

fn sample_project_entries(entry_count: u64) -> Project {
    let mut names = BTreeMap::new();
    let mut comments = BTreeMap::new();
    let mut signatures = BTreeMap::new();
    let mut breakpoints = Vec::new();
    let mut watchpoints = Vec::new();
    for i in 0..entry_count {
        let addr = 0x401000 + i * 0x40;
        names.insert(addr, format!("renamed_function_{i}"));
        comments.insert(
            addr,
            Comment {
                text: format!("note about function {i}"),
            },
        );
        signatures.insert(
            addr,
            Signature {
                returns: Some("int".to_string()),
                params: vec![
                    Param {
                        type_name: "char *".to_string(),
                        name: "buf".to_string(),
                    },
                    Param {
                        type_name: "size_t".to_string(),
                        name: "len".to_string(),
                    },
                ],
            },
        );
        if i % 4 == 0 {
            breakpoints.push(addr + 4);
        }
        if i % 8 == 0 {
            watchpoints.push(Watch {
                address: addr + 0x100,
                size: 8,
                on_read: false,
                on_write: true,
            });
        }
    }
    Project {
        schema_version: fission_project::SCHEMA_VERSION,
        binary_hash: "bench-binary-hash".to_string(),
        binary_path: "/synthetic/sample.bin".to_string(),
        names,
        comments,
        signatures,
        breakpoints,
        watchpoints,
        history: EditHistory::default(),
    }
}

fn make_binary() -> fission_loader::LoadedBinary {
    LoadedBinaryBuilder::new("sample.bin".into(), DataBuffer::Heap(vec![0x90; 16]))
        .format("TEST")
        .image_base(0x400000)
        .is_64bit(true)
        .add_function(FunctionInfo {
            name: "FUN_00401230".into(),
            address: 0x401230,
            size: 16,
            ..Default::default()
        })
        .build()
        .expect("synthetic binary")
}

fn main() {
    let project = sample_project();
    let json = project.to_json_text().expect("serialize project");

    measure("project_to_json_64", 2_000, || {
        black_box(project.to_json_text().expect("serialize"));
    });
    measure("project_from_json_bytes_64", 2_000, || {
        black_box(Project::from_json_bytes(black_box(json.as_bytes()), "bench").expect("parse"));
    });
    measure("project_validate_64", 5_000, || {
        black_box(
            project
                .validate_with_limits(&ProjectLimits::default())
                .expect("valid"),
        );
    });

    let mut history_project = sample_project();
    measure("project_record_edit", 5_000, || {
        let before = history_project.clone();
        history_project.set_name(0x402000, "edited_name");
        black_box(history_project.record_edit(&before).expect("record edit"));
    });

    let mut binary = make_binary();
    binary.inner_mut().hash = project.binary_hash.clone();
    measure("project_apply_64", 2_000, || {
        let mut fresh = binary.clone();
        black_box(project.apply(&mut fresh).expect("apply"));
    });

    let signature_text = "int parse_header(char *buf, const struct stat *st, void (*cb)(int, int))";
    measure("signature_parse", 20_000, || {
        black_box(parse_signature(black_box(signature_text)).expect("parse signature"));
    });
    let parsed = parse_signature(signature_text).expect("parse signature");
    measure("signature_render", 20_000, || {
        black_box(render_signature(black_box(&parsed)));
    });

    for (entries, iters) in [(8u64, 5_000usize), (32, 3_000), (128, 500)] {
        let scaled_project = sample_project_entries(entries);
        let scaled_json = scaled_project
            .to_json_text()
            .expect("serialize scaled project");
        let name = format!("scaling_project_to_json_n{entries}");
        measure(&name, iters, || {
            black_box(
                scaled_project
                    .to_json_text()
                    .expect("serialize scaled project")
                    .len(),
            );
        });
        let name = format!("scaling_project_from_json_bytes_n{entries}");
        measure(&name, iters, || {
            black_box(
                Project::from_json_bytes(black_box(scaled_json.as_bytes()), "bench")
                    .expect("parse scaled project"),
            );
        });
    }

    measure_alloc("alloc_project_to_json_64", 1_000, || {
        black_box(project.to_json_text().expect("serialize").len());
    });
    measure_alloc("alloc_project_from_json_64", 500, || {
        black_box(Project::from_json_bytes(black_box(json.as_bytes()), "bench").expect("parse"));
    });
    measure_alloc("alloc_signature_parse", 10_000, || {
        black_box(parse_signature(black_box(signature_text)).expect("parse signature"));
    });
    measure_alloc("alloc_signature_render", 10_000, || {
        black_box(render_signature(black_box(&parsed)));
    });
}
