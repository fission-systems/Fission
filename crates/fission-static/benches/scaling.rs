//! Scaling benchmarks for static analysis hot paths (in-house harness:
//! `common/mod.rs`): `structuring_cfg_edges` across CFG sizes and shapes, and
//! binary loading across corpus size classes, plus allocations per call.
//!
//! Run with: `cargo bench --profile quick-release -p fission-static --bench scaling`
//!
//! PE/binary loading benchmarks run only when **`FISSION_BENCH_PE_CORPUS`** is set to an existing
//! directory with `small`/`medium`/`large` subdirectories (plus an optional `commercial_binary`).
//! Without it, those benches are skipped, so the crate depends on no external corpus.

mod common;

use common::{BenchmarkId, Criterion, black_box};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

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

fn allocation_benchmark() {
    let measure = std::env::args().any(|arg| arg == "--bench");
    for size in [16usize, 64] {
        let func = build_diamond_cfg(size);
        let name = format!("alloc_structuring_cfg_edges_{size}");
        if measure {
            measure_alloc(&name, 2_000, || {
                let result = fission_pcode_ir::block_cfg::structuring_cfg_edges(black_box(&func));
                black_box(result);
            });
        } else {
            let result = fission_pcode_ir::block_cfg::structuring_cfg_edges(black_box(&func));
            black_box(result);
            println!("{name}: ok");
        }
    }
}

/// Build a synthetic PcodeFunction with `n` blocks forming a diamond CFG.
fn build_diamond_cfg(n: usize) -> PcodeFunction {
    let mut blocks = Vec::with_capacity(n);
    for i in 0..n {
        let addr = (0x1000 + i * 0x10) as u64;
        let ops = vec![PcodeOp {
            seq_num: i as u32,
            opcode: if i == n - 1 {
                PcodeOpcode::Return
            } else {
                PcodeOpcode::Branch
            },
            address: addr,
            output: None,
            inputs: vec![Varnode {
                space_id: 0,
                offset: addr + 0x10,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }],
            asm_mnemonic: None,
        }];
        blocks.push(PcodeBasicBlock {
            index: i as u32,
            start_address: addr,
            successors: if i + 1 < n {
                vec![(i + 1) as u32]
            } else {
                vec![]
            },
            ops,
        });
    }
    PcodeFunction { blocks }
}

/// Build a complex CFG with multiple branches and loops
fn build_complex_cfg(depth: usize, branches: usize) -> PcodeFunction {
    let mut blocks = Vec::new();
    let mut block_id = 0u32;

    // Generate nested block structure
    for d in 0..depth {
        for b in 0..branches {
            let addr = (0x2000 + d as u64 * 0x1000 + b as u64 * 0x100) as u64;
            let ops = vec![PcodeOp {
                seq_num: block_id,
                opcode: if d == depth - 1 && b == branches - 1 {
                    PcodeOpcode::Return
                } else {
                    PcodeOpcode::CBranch
                },
                address: addr,
                output: None,
                inputs: vec![Varnode {
                    space_id: 0,
                    offset: addr + 0x10,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                asm_mnemonic: None,
            }];
            let is_last = d == depth - 1 && b == branches - 1;
            blocks.push(PcodeBasicBlock {
                index: block_id,
                start_address: addr,
                successors: if is_last { vec![] } else { vec![block_id + 1] },
                ops,
            });
            block_id += 1;
        }
    }

    PcodeFunction { blocks }
}

fn structuring_cfg_edges_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("structuring_cfg_edges");

    // Benchmark different CFG sizes
    for size in [16, 64, 256].iter() {
        let func = build_diamond_cfg(*size);
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, _| {
            b.iter(|| {
                let result = fission_pcode_ir::block_cfg::structuring_cfg_edges(black_box(&func));
                black_box(result)
            })
        });
    }

    // Benchmark complex CFGs
    for (depth, branches) in [(2, 4), (3, 4), (4, 2)].iter() {
        let func = build_complex_cfg(*depth, *branches);
        let name = format!("complex_d{}_b{}", depth, branches);
        group.bench_with_input(BenchmarkId::from_parameter(&name), &name, |b, _| {
            b.iter(|| {
                let result = fission_pcode_ir::block_cfg::structuring_cfg_edges(black_box(&func));
                black_box(result)
            })
        });
    }

    group.finish();
}

fn binary_load_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("binary_loading");
    group.sample_size(50); // Reduce sample size for I/O-heavy benchmark

    let binary_dir: PathBuf = match std::env::var_os("FISSION_BENCH_PE_CORPUS") {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_dir() {
                p
            } else {
                group.finish();
                return;
            }
        }
        None => {
            group.finish();
            return;
        }
    };

    // Benchmark different binary sizes
    let sizes = vec!["small", "medium", "large"];

    for size in sizes {
        let size_dir = binary_dir.join(size);

        if size_dir.exists() {
            if let Ok(entries) = fs::read_dir(&size_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file()
                        && (path
                            .extension()
                            .map_or(false, |ext| ext == "exe" || ext == "dll" || ext == "sys"))
                    {
                        let binary_name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("unknown");

                        if let Ok(bytes) = fs::read(&path) {
                            let benchmark_id = format!("{}_{}", size, binary_name);
                            group.bench_with_input(
                                BenchmarkId::from_parameter(&benchmark_id),
                                &benchmark_id,
                                |b, _| {
                                    let binary_bytes = bytes.clone();
                                    b.iter(|| {
                                        let binary = fission_loader::LoadedBinary::from_bytes(
                                            black_box(binary_bytes.clone()),
                                            binary_name.to_string(),
                                        );
                                        black_box(binary)
                                    })
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    // Also benchmark commercial binaries if available
    let commercial_dir = binary_dir.join("commercial_binary");
    if commercial_dir.exists() {
        if let Ok(entries) = fs::read_dir(&commercial_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && (path
                        .extension()
                        .map_or(false, |ext| ext == "exe" || ext == "dll" || ext == "sys"))
                {
                    let binary_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown");

                    if let Ok(bytes) = fs::read(&path) {
                        let benchmark_id = format!("commercial_{}", binary_name);
                        group.bench_with_input(
                            BenchmarkId::from_parameter(&benchmark_id),
                            &benchmark_id,
                            |b, _| {
                                let binary_bytes = bytes.clone();
                                b.iter(|| {
                                    let binary = fission_loader::LoadedBinary::from_bytes(
                                        black_box(binary_bytes.clone()),
                                        binary_name.to_string(),
                                    );
                                    black_box(binary)
                                })
                            },
                        );
                    }
                }
            }
        }
    }

    group.finish();
}

fn main() {
    let mut c = Criterion::from_args();
    structuring_cfg_edges_benchmark(&mut c);
    binary_load_benchmark(&mut c);
    allocation_benchmark();
}
