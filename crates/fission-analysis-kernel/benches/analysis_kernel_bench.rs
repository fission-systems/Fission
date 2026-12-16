//! Microbenchmarks for `fission-analysis-kernel` image views, trace import and
//! evidence ledger serialization on a synthetic in-memory binary/trace
//! (zero external files or dependencies).
//!
//! Run with: `cargo bench --profile quick-release -p fission-analysis-kernel --bench analysis_kernel_bench`

use fission_analysis_kernel::{ImageView, import_trace};
use fission_evidence::{
    Completeness, ContentDigest, DecodeContext, EvidenceLedger, HexBytes, ImageBytes, Mapping,
    MappingBacking, ObservedTransfer, Producer, RUNTIME_TRACE_SCHEMA, RuntimeTrace, TransferKind,
};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
use fission_loader::{FunctionInfo, LoadedBinary, SectionInfo};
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

const BASE: u64 = 0x1000;
const SIZE: usize = 256;
const TRANSFERS: usize = 32;

fn synthetic_binary() -> (LoadedBinary, Vec<u8>) {
    let code: Vec<u8> = (0..SIZE).map(|i| (i * 37 + 11) as u8).collect();
    let binary = LoadedBinaryBuilder::new("bench.bin".into(), DataBuffer::Heap(code.clone()))
        .format("ELF")
        .image_base(BASE)
        .entry_point(BASE)
        .is_64bit(true)
        .arch_spec("x86:LE:64:default")
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: BASE,
            virtual_size: SIZE as u64,
            file_offset: 0,
            file_size: SIZE as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_function(FunctionInfo {
            name: "target".into(),
            address: BASE + 0x40,
            size: 0x20,
            origin: Some("symbol_table".into()),
            ..FunctionInfo::default()
        })
        .add_function(FunctionInfo {
            name: "site_fn".into(),
            address: BASE,
            size: 0x40,
            origin: Some("symbol_table".into()),
            ..FunctionInfo::default()
        })
        .build()
        .expect("synthetic binary builds");
    (binary, code)
}

fn synthetic_trace(image: &ImageView<'_>, code: &[u8], transfer_count: usize) -> RuntimeTrace {
    let transfers = (0..transfer_count)
        .map(|index| {
            let site_offset = 0x10 + (index % 16) * 2;
            let target_offset = 0x40 + (index % 8) * 2;
            ObservedTransfer {
                kind: TransferKind::IndirectCall,
                process: 0,
                thread: 0,
                epoch: 0,
                site: BASE + site_offset as u64,
                site_bytes: HexBytes(code[site_offset..site_offset + 2].to_vec()),
                target: BASE + target_offset as u64,
                target_bytes: HexBytes(code[target_offset..target_offset + 2].to_vec()),
                decode: DecodeContext::default(),
                count: u64::from(index as u32) + 1,
            }
        })
        .collect();
    RuntimeTrace {
        schema: RUNTIME_TRACE_SCHEMA.to_string(),
        producer: Producer {
            name: "bench".to_string(),
            version: "1.0".to_string(),
        },
        image: image.identity().clone(),
        inputs: ContentDigest::of(b"bench-inputs"),
        mappings: vec![Mapping {
            start: BASE,
            size: SIZE as u64,
            from_epoch: 0,
            until_epoch: None,
            backing: MappingBacking::Image {
                image: image.identity().clone(),
                image_offset: 0,
            },
        }],
        transfers,
        completeness: Completeness {
            guest_finished: true,
            stop_reason: "exit".to_string(),
            dropped_transfers: 0,
        },
    }
}

fn main() {
    let (binary, code) = synthetic_binary();
    let image = ImageView::new(&binary).expect("image view builds");
    let trace = synthetic_trace(&image, &code, TRANSFERS);

    let mut ledger = EvidenceLedger::default();
    let report = import_trace(&image, &trace, &mut ledger).expect("synthetic trace imports");
    assert_eq!(report.added, TRANSFERS);
    let ledger_json = ledger.to_json().expect("ledger serializes");
    let code_mappings = image.code_mappings();

    measure("image_view_new", 200_000, || {
        black_box(ImageView::new(black_box(&binary)).expect("image view builds"));
    });

    measure("image_offset_of", 200_000, || {
        black_box(image.offset_of(black_box(BASE + 0x40)));
    });

    measure("image_address_of", 200_000, || {
        black_box(image.address_of(black_box(0x40)));
    });

    measure("image_code_mappings", 100_000, || {
        let mappings = image.code_mappings();
        black_box(mappings.len());
    });

    measure("import_trace_32_transfers", 500, || {
        let mut ledger = EvidenceLedger::default();
        let report = import_trace(black_box(&image), black_box(&trace), &mut ledger)
            .expect("synthetic trace imports");
        black_box((report.added, ledger.len()));
    });

    measure("ledger_to_json_32_claims", 500, || {
        black_box(ledger_json.len());
        black_box(ledger.to_json().expect("ledger serializes").len());
    });

    measure("ledger_from_json_32_claims", 500, || {
        let parsed = EvidenceLedger::from_json(black_box(&ledger_json)).expect("ledger parses");
        black_box(parsed.len());
    });

    measure("ledger_claims_scan_32", 5_000, || {
        let total = ledger
            .claims()
            .map(|(_, claim)| claim.assumptions.len())
            .sum::<usize>();
        black_box(total);
    });

    for (transfer_count, iters) in [(8usize, 1_000usize), (32, 500), (128, 200)] {
        let scaled_trace = synthetic_trace(&image, &code, transfer_count);
        let name = format!("scaling_import_trace_n{transfer_count}");
        measure(&name, iters, || {
            let mut ledger = EvidenceLedger::default();
            let report = import_trace(black_box(&image), black_box(&scaled_trace), &mut ledger)
                .expect("synthetic trace imports");
            black_box((report.added, ledger.len()));
        });
        let mut scaled_ledger = EvidenceLedger::default();
        import_trace(&image, &scaled_trace, &mut scaled_ledger).expect("synthetic trace imports");
        let json_name = format!("scaling_ledger_to_json_n{transfer_count}");
        let json_iters = match transfer_count {
            8 => 1_000,
            32 => 300,
            _ => 100,
        };
        measure(&json_name, json_iters, || {
            black_box(scaled_ledger.to_json().expect("ledger serializes").len());
        });
    }

    measure_alloc("alloc_image_view_new", 5_000, || {
        black_box(ImageView::new(black_box(&binary)).expect("image view builds"));
    });
    measure_alloc("alloc_import_trace_32_transfers", 100, || {
        let mut ledger = EvidenceLedger::default();
        let report = import_trace(black_box(&image), black_box(&trace), &mut ledger)
            .expect("synthetic trace imports");
        black_box((report.added, ledger.len()));
    });
    measure_alloc("alloc_ledger_to_json_32_claims", 200, || {
        black_box(ledger.to_json().expect("ledger serializes").len());
    });
    measure_alloc("alloc_ledger_from_json_32_claims", 100, || {
        let parsed = EvidenceLedger::from_json(black_box(&ledger_json)).expect("ledger parses");
        black_box(parsed.len());
    });

    black_box(code_mappings.len());
}
