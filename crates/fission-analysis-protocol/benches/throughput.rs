//! Microbenchmarks for `fission-analysis-protocol` serde JSON round-trips of
//! shared CLI response shapes.
//!
//! Run with: `cargo bench --profile quick-release -p fission-analysis-protocol --bench throughput`

use fission_analysis_protocol::{
    CallGraphEdge, CallGraphNode, CallGraphResponse, DisasmResponse, DisasmRow, EvidenceImport,
    EvidenceImportedTrace, ExcludedEvidence, FnEntry, FunctionsResponse, INDIRECT_TARGETS_SCHEMA,
    IndirectSite, IndirectSiteKind, IndirectTargetsView, Observation, ObservedCandidate,
    StaticCandidate, TargetAttribution, TargetSetCompleteness,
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

fn main() {
    let functions = FunctionsResponse {
        functions: (0..128u64)
            .map(|i| FnEntry {
                addr: 0x401000 + i * 0x40,
                name: format!("function_{i}"),
                is_import: i % 7 == 0,
                is_export: i % 11 == 0,
                is_thunk: i % 13 == 0,
                size: 32 + i,
                calling_convention: Some("cdecl".to_string()),
                return_type: Some("int".to_string()),
                parameter_types: vec!["char *".to_string(), "size_t".to_string()],
                symbol_source: Some("symbol_table".to_string()),
            })
            .collect(),
        analyzing: false,
    };
    let functions_json = serde_json::to_string(&functions).expect("serialize functions");

    let callgraph = CallGraphResponse {
        nodes: (0..96u64)
            .map(|i| CallGraphNode {
                address: 0x401000 + i * 0x40,
                name: format!("function_{i}"),
                caller_count: (i % 5) as usize,
                callee_count: ((i * 3) % 7) as usize,
            })
            .collect(),
        edges: (0..192u64)
            .map(|i| CallGraphEdge {
                caller_addr: 0x401000 + (i % 96) * 0x40,
                callee_addr: 0x401000 + ((i * 7) % 96) * 0x40,
                call_site: 0x401010 + (i % 96) * 0x40,
                is_indirect: i % 9 == 0,
                kind: Default::default(),
            })
            .collect(),
        total_call_sites: 192,
    };
    let callgraph_json = serde_json::to_string(&callgraph).expect("serialize callgraph");

    let disasm = DisasmResponse {
        rows: (0..128u64)
            .map(|i| DisasmRow {
                address: 0x401000 + i * 4,
                bytes_hex: "4889e5".to_string(),
                text: format!("mov rbp, rsp ; row {i}"),
                target_addr: (i % 3 == 0).then_some(0x402000 + i * 8),
                refers_to: Some(format!("symbol_{i}")),
            })
            .collect(),
    };
    let disasm_json = serde_json::to_string(&disasm).expect("serialize disasm");

    let indirect = IndirectTargetsView {
        incomplete_lift: None,
        schema: INDIRECT_TARGETS_SCHEMA.to_string(),
        image: "blake3:0000000000000000000000000000000000000000000000000000000000000000"
            .to_string(),
        function_address: 0x401000,
        function_name: Some("dispatch".to_string()),
        sites: (0..32u64)
            .map(|i| IndirectSite {
                address: 0x401100 + i * 8,
                kind: if i % 2 == 0 {
                    IndirectSiteKind::Call
                } else {
                    IndirectSiteKind::Jump
                },
                in_static_lift: i % 3 != 0,
                target_set: TargetSetCompleteness::Open,
                static_candidates: vec![StaticCandidate {
                    address: 0x402000 + i * 0x10,
                    name: Some(format!("target_{i}")),
                }],
                observed_candidates: vec![ObservedCandidate {
                    attribution: TargetAttribution::Image,
                    address: 0x402000 + i * 0x10,
                    name: Some(format!("target_{i}")),
                    detail: None,
                    observations: vec![Observation {
                        evidence_id: format!("evidence_{i}"),
                        source: "runtime_observation".to_string(),
                        verification: "observed_agreement".to_string(),
                        producer: "bench".to_string(),
                        producer_version: "1.0.0".to_string(),
                        run: Some("run_0".to_string()),
                        process: Some(1),
                        thread: Some(1),
                        epoch: Some(0),
                        artifacts: vec!["fission-runtime-trace-v1 blake3:00 #0".to_string()],
                        assumptions: vec![],
                    }],
                }],
            })
            .collect(),
        excluded: vec![ExcludedEvidence {
            evidence_id: "evidence_excluded".to_string(),
            site_address: 0x401100,
            reason: "other image".to_string(),
        }],
        other_image_claims: 2,
    };
    let indirect_json = serde_json::to_string(&indirect).expect("serialize indirect view");

    let import = EvidenceImport {
        claims: 64,
        traces: vec![EvidenceImportedTrace {
            trace: "blake3:1111".to_string(),
            run: "blake3:2222".to_string(),
            added: 16,
            duplicate: 4,
            unattributed_sites: 1,
            complete: true,
        }],
    };
    let import_json = serde_json::to_string(&import).expect("serialize import");

    measure("functions_serialize_128", 2_000, || {
        black_box(
            serde_json::to_string(black_box(&functions))
                .expect("serialize")
                .len(),
        );
    });
    measure("functions_deserialize_128", 2_000, || {
        black_box(
            serde_json::from_str::<FunctionsResponse>(black_box(&functions_json))
                .expect("deserialize"),
        );
    });
    measure("callgraph_serialize_96x192", 1_000, || {
        black_box(
            serde_json::to_string(black_box(&callgraph))
                .expect("serialize")
                .len(),
        );
    });
    measure("callgraph_deserialize_96x192", 1_000, || {
        black_box(
            serde_json::from_str::<CallGraphResponse>(black_box(&callgraph_json))
                .expect("deserialize"),
        );
    });
    measure("disasm_serialize_128", 2_000, || {
        black_box(
            serde_json::to_string(black_box(&disasm))
                .expect("serialize")
                .len(),
        );
    });
    measure("disasm_deserialize_128", 2_000, || {
        black_box(
            serde_json::from_str::<DisasmResponse>(black_box(&disasm_json)).expect("deserialize"),
        );
    });
    measure("indirect_view_serialize_32", 500, || {
        black_box(
            serde_json::to_string(black_box(&indirect))
                .expect("serialize")
                .len(),
        );
    });
    measure("indirect_view_deserialize_32", 500, || {
        black_box(
            serde_json::from_str::<IndirectTargetsView>(black_box(&indirect_json))
                .expect("deserialize"),
        );
    });
    measure("evidence_import_serialize", 10_000, || {
        black_box(
            serde_json::to_string(black_box(&import))
                .expect("serialize")
                .len(),
        );
    });
    measure("evidence_import_deserialize", 10_000, || {
        black_box(
            serde_json::from_str::<EvidenceImport>(black_box(&import_json)).expect("deserialize"),
        );
    });

    for (count, iters) in [(8u64, 5_000usize), (32, 3_000), (128, 1_000)] {
        let scaled_functions = FunctionsResponse {
            functions: (0..count)
                .map(|i| FnEntry {
                    addr: 0x401000 + i * 0x40,
                    name: format!("function_{i}"),
                    is_import: i % 7 == 0,
                    is_export: i % 11 == 0,
                    is_thunk: i % 13 == 0,
                    size: 32 + i,
                    calling_convention: Some("cdecl".to_string()),
                    return_type: Some("int".to_string()),
                    parameter_types: vec!["char *".to_string(), "size_t".to_string()],
                    symbol_source: Some("symbol_table".to_string()),
                })
                .collect(),
            analyzing: false,
        };
        let scaled_json =
            serde_json::to_string(&scaled_functions).expect("serialize scaled functions");
        let name = format!("scaling_functions_serialize_n{count}");
        measure(&name, iters, || {
            black_box(
                serde_json::to_string(black_box(&scaled_functions))
                    .expect("serialize")
                    .len(),
            );
        });
        let name = format!("scaling_functions_deserialize_n{count}");
        measure(&name, iters, || {
            black_box(
                serde_json::from_str::<FunctionsResponse>(black_box(&scaled_json))
                    .expect("deserialize"),
            );
        });
    }

    measure_alloc("alloc_functions_serialize_128", 1_000, || {
        black_box(
            serde_json::to_string(black_box(&functions))
                .expect("serialize")
                .len(),
        );
    });
    measure_alloc("alloc_functions_deserialize_128", 500, || {
        black_box(
            serde_json::from_str::<FunctionsResponse>(black_box(&functions_json))
                .expect("deserialize"),
        );
    });
    measure_alloc("alloc_disasm_serialize_128", 2_000, || {
        black_box(
            serde_json::to_string(black_box(&disasm))
                .expect("serialize")
                .len(),
        );
    });
    measure_alloc("alloc_indirect_view_serialize_32", 1_000, || {
        black_box(
            serde_json::to_string(black_box(&indirect))
                .expect("serialize")
                .len(),
        );
    });
}
