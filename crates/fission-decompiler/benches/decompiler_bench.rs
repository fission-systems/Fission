//! Microbenchmarks for `fission-decompiler` similarity feature extraction and
//! corpus/index search, failure taxonomy/routing helpers, legacy prebuilt
//! p-code selection, and single-flight cache coordination.
//!
//! Synthetic inputs only; no lifters, binaries, or `.sla` resources are used.
//!
//! Run with: `cargo bench --profile quick-release -p fission-decompiler --bench decompiler_bench`

use fission_decompiler::context::DecompContext;
use fission_decompiler::facts::{
    ExecutionMode, SingleFlightCache, callee_summary_single_flight_metrics,
};
use fission_decompiler::orchestration::engine::select_nir_output_from_pcode;
use fission_decompiler::orchestration::request::{DecompileRequest, decompile_prebuilt_pcode};
use fission_decompiler::orchestration::taxonomy::{
    classify_native_failure_kind, classify_nir_failure_refined, nir_fallback_reason_with_kind,
};
use fission_decompiler::orchestration::types::{NirEngineMode, NirRoutingResolver, NirSelection};
use fission_decompiler::similarity::{
    SimilarityCorpus, SimilarityIndex, SimilarityIndexDocument, extract_function_features,
    extract_function_features_with_provenance,
};
use fission_decompiler::{
    NirRenderOptions, PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode,
};
use fission_loader::loader::types::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::num::NonZeroUsize;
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
    // Warmup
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

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 1,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 3,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn cst(val: i64, size: u32) -> Varnode {
    Varnode::constant(val, size)
}

fn op(
    seq_num: u32,
    opcode: PcodeOpcode,
    address: u64,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn synthetic_function(seed: u64, blocks: u32, ops_per_block: u32) -> PcodeFunction {
    let mut result = Vec::new();
    for b in 0..blocks {
        let start = 0x401000u64 + u64::from(b) * 0x100;
        let mut ops = Vec::new();
        let mut seq = 0u32;
        for i in 0..ops_per_block {
            let addr = start + u64::from(i) * 4;
            let tmp = 0x1000 + u64::from(i) * 8;
            match i % 5 {
                0 => ops.push(op(
                    seq,
                    PcodeOpcode::Copy,
                    addr,
                    Some(uniq(tmp, 4)),
                    vec![reg(0x38 + seed % 8 * 8, 4)],
                )),
                1 => ops.push(op(
                    seq,
                    PcodeOpcode::IntAdd,
                    addr,
                    Some(uniq(tmp + 4, 4)),
                    vec![uniq(tmp, 4), cst(seed as i64 % 31 + 1, 4)],
                )),
                2 => ops.push(op(
                    seq,
                    PcodeOpcode::IntSub,
                    addr,
                    Some(uniq(tmp + 4, 4)),
                    vec![reg(0x30, 4), cst(3, 4)],
                )),
                3 => ops.push(op(
                    seq,
                    PcodeOpcode::Copy,
                    addr,
                    Some(reg(0x00, 4)),
                    vec![uniq(tmp + 4, 4)],
                )),
                _ => ops.push(op(
                    seq,
                    PcodeOpcode::IntXor,
                    addr,
                    Some(uniq(tmp + 4, 4)),
                    vec![uniq(tmp + 4, 4), cst(0, 4)],
                )),
            }
            seq += 1;
        }
        let last = start + u64::from(ops_per_block) * 4;
        let successors = if b + 1 < blocks { vec![b + 1] } else { vec![] };
        if b + 1 < blocks {
            ops.push(op(
                seq,
                PcodeOpcode::Branch,
                last,
                None,
                vec![cst((0x401000 + u64::from(b + 1) * 0x100) as i64, 8)],
            ));
        } else {
            ops.push(op(seq, PcodeOpcode::Return, last, None, vec![reg(0x00, 4)]));
        }
        result.push(PcodeBasicBlock {
            index: b,
            start_address: start,
            successors,
            ops,
        });
    }
    PcodeFunction { blocks: result }
}

fn synthetic_binary() -> fission_loader::LoadedBinary {
    let mut data = vec![0u8; 4096];
    data[0x100..0x110].copy_from_slice(b"benchmark_data\0\0");
    LoadedBinaryBuilder::new("bench.exe".to_string(), DataBuffer::Heap(data))
        .format("PE")
        .is_64bit(true)
        .image_base(0x140000000)
        .entry_point(0x140001000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x140001000,
            virtual_size: 0x1000,
            file_offset: 0x400,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_function(FunctionInfo {
            name: "sub_140001000".to_string(),
            address: 0x140001000,
            size: 0x80,
            is_export: false,
            is_import: false,
            origin: Some("scan".to_string()),
            kind: Some("code".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        })
        .build()
        .expect("synthetic binary builds")
}

fn synthetic_index(corpus: &[Vec<u32>]) -> SimilarityIndex {
    let mut index = SimilarityIndex::new();
    index.upsert_many((0..corpus.len()).map(|i| SimilarityIndexDocument {
        binary_hash: "bench_hash".to_string(),
        binary_path: "bench".to_string(),
        function_address: 0x401000 + i as u64 * 0x100,
        function_name: format!("bench_{i}"),
        aliases: Vec::new(),
        language_id: "x86:LE:64:default".to_string(),
        features: corpus[i].clone(),
        feature_provenance: None,
    }));
    index
}

fn main() {
    let small = synthetic_function(3, 2, 10);
    let medium = synthetic_function(5, 4, 12);
    let large = synthetic_function(7, 8, 12);

    let medium_features = extract_function_features(&medium);

    measure("similarity_extract_small", 10_000, || {
        let features = extract_function_features(black_box(&small));
        black_box(features.len());
    });
    measure("similarity_extract_medium", 5_000, || {
        let features = extract_function_features(black_box(&medium));
        black_box(features.len());
    });
    measure("similarity_extract_provenance", 2_000, || {
        let extracted = extract_function_features_with_provenance(black_box(&large));
        black_box(extracted.features.len());
    });

    let mut corpus = SimilarityCorpus::new();
    for i in 0..64u64 {
        let f = synthetic_function(i, 3, 8);
        let features = extract_function_features(&f);
        corpus.add(format!("f{i}"), features);
    }
    // Include exact query feature sets for deterministic queries.
    corpus.add("query_medium", medium_features.clone());
    measure("similarity_corpus_query_medium", 2_000, || {
        let hits = corpus.query_top_k(black_box(&medium_features), 8);
        black_box(hits.len());
    });

    let mut docs = Vec::new();
    for i in 0..64u64 {
        let f = synthetic_function(i, 3, 8);
        docs.push(extract_function_features(&f));
    }
    docs.push(medium_features.clone());
    let index = synthetic_index(&docs);
    let prepared = index.prepare_search();
    measure("similarity_index_prepare_search", 1_500, || {
        let search = index.prepare_search();
        black_box(
            search
                .query_top_k(black_box(&medium_features), None, 8)
                .len(),
        );
    });
    measure("similarity_index_prepared_query", 3_000, || {
        let hits = prepared.query_top_k(black_box(&medium_features), None, 8);
        black_box(hits.len());
    });

    let large_text = "unsupported_cfg_region_shape: loop with irreducible entry edge at block 7";
    measure("taxonomy_classify_nir_refined", 250_000, || {
        black_box(classify_nir_failure_refined(black_box(large_text)));
    });
    let native_err = "Ghidra LowLevelError: Could not find op at target address 0x401000";
    measure("taxonomy_classify_native", 250_000, || {
        black_box(classify_native_failure_kind(black_box(native_err)));
    });
    measure("taxonomy_fallback_reason", 500_000, || {
        black_box(nir_fallback_reason_with_kind(
            black_box("nir_timeout"),
            "worker timed out",
        ));
    });

    let selection = NirRoutingResolver::nir_fallback("nir_unsupported: bench");
    measure("routing_resolver_from_selection", 500_000, || {
        let decision = NirRoutingResolver::from_selection(black_box(&selection));
        black_box(decision.fell_back);
    });
    measure("routing_legacy_mode", 500_000, || {
        let legacy: NirSelection = NirRoutingResolver::legacy_mode();
        black_box(legacy.engine_used);
    });

    let binary = synthetic_binary();
    let render_options = NirRenderOptions::default();

    measure("legacy_prebuilt_pcode_request", 10_000, || {
        let request = DecompileRequest {
            binary: &binary,
            fact_store: None,
            function_address: 0x140001000,
            function_name: Some("sub_140001000"),
            engine_mode: NirEngineMode::Legacy,
            timeout_ms: None,
            render_options: Some(render_options.clone()),
        };
        let result = decompile_prebuilt_pcode(black_box(&small), &request).unwrap();
        black_box((result.code.is_some(), result.routing.engine_used));
    });

    measure("legacy_select_pcode_direct", 10_000, || {
        let selected = select_nir_output_from_pcode(
            black_box(&small),
            black_box(&binary),
            0x140001000,
            "sub_140001000",
            NirEngineMode::Legacy,
            None,
            render_options.clone(),
        )
        .unwrap();
        black_box(selected.fell_back);
    });

    let context_fixture = synthetic_binary();
    measure("decomp_context_from_synthetic", 2_000, || {
        let ctx = DecompContext::new(black_box(&context_fixture), 0x140001000);
        black_box(ctx.type_context().call_targets.len());
    });

    let cache: SingleFlightCache<u64, u64> = SingleFlightCache::new(NonZeroUsize::new(64).unwrap());
    let mut counter = 0u64;
    for i in 0..32u64 {
        cache
            .get_or_try_compute(i, ExecutionMode::SingleFlight, || {
                counter += 1;
                Ok(counter)
            })
            .unwrap();
    }
    measure("single_flight_cache_hit", 100_000, || {
        let value = cache
            .get_or_try_compute(black_box(7), ExecutionMode::SingleFlight, || Ok(0))
            .unwrap();
        black_box(value);
    });
    let mut next_miss_key = 1_000u64;
    measure("single_flight_cache_miss", 20_000, || {
        let key = next_miss_key;
        next_miss_key += 1;
        let value = cache
            .get_or_try_compute(black_box(key), ExecutionMode::SingleFlight, || Ok(key + 1))
            .unwrap();
        black_box(value);
    });
    measure("single_flight_metrics_snapshot", 500_000, || {
        black_box(cache.metrics_snapshot());
    });

    measure("callee_summary_metrics_global", 500_000, || {
        black_box(callee_summary_single_flight_metrics());
    });

    for blocks in [1u32, 4, 16] {
        let scaled = synthetic_function(3, blocks, 8);
        let features = extract_function_features(&scaled);
        assert!(!features.is_empty());
        let iters = match blocks {
            1 => 3_000,
            4 => 800,
            _ => 200,
        };
        let name = format!("scaling_similarity_extract_nblocks{blocks}");
        measure(&name, iters, || {
            let extracted = extract_function_features(black_box(&scaled));
            black_box(extracted.len());
        });
    }

    for docs in [16usize, 64, 256] {
        let mut doc_features = Vec::with_capacity(docs);
        for i in 0..docs as u64 {
            let f = synthetic_function(i, 2, 6);
            doc_features.push(extract_function_features(&f));
        }
        let query = doc_features[0].clone();
        let scaled_index = synthetic_index(&doc_features);
        let iters = match docs {
            16 => 1_200,
            64 => 350,
            _ => 100,
        };
        let name = format!("scaling_similarity_query_ndocs{docs}");
        measure(&name, iters, || {
            let search = scaled_index.prepare_search();
            let hits = search.query_top_k(black_box(&query), None, 8);
            black_box(hits.len());
        });
    }

    for count in [1usize, 4, 16] {
        let iters = match count {
            1 => 100_000,
            4 => 30_000,
            _ => 8_000,
        };
        let name = format!("scaling_single_flight_hit_batch_n{count}");
        measure(&name, iters, || {
            let mut total = 0u64;
            for _ in 0..count {
                total += cache
                    .get_or_try_compute(black_box(7), ExecutionMode::SingleFlight, || Ok(0))
                    .unwrap();
            }
            black_box(total);
        });
    }

    for len in [32usize, 128, 512] {
        let base = "unsupported_cfg_region_shape: ";
        let mut text = String::with_capacity(len);
        text.push_str(base);
        while text.len() < len {
            text.push('x');
        }
        text.truncate(len);
        let iters = match len {
            32 => 100_000,
            128 => 50_000,
            _ => 20_000,
        };
        let name = format!("scaling_taxonomy_classify_len{len}");
        measure(&name, iters, || {
            black_box(classify_nir_failure_refined(black_box(&text)));
        });
    }

    measure_alloc("alloc_similarity_extract_features", 2_000, || {
        let features = extract_function_features(black_box(&medium));
        black_box(features.len());
    });
    measure_alloc("alloc_similarity_prepared_query", 500, || {
        let hits = prepared.query_top_k(black_box(&medium_features), None, 8);
        black_box(hits.len());
    });
    measure_alloc("alloc_taxonomy_classify_nir", 5_000, || {
        black_box(classify_nir_failure_refined(black_box(large_text)));
    });
    let alloc_request = DecompileRequest {
        binary: &binary,
        fact_store: None,
        function_address: 0x140001000,
        function_name: Some("sub_140001000"),
        engine_mode: NirEngineMode::Legacy,
        timeout_ms: None,
        render_options: Some(render_options.clone()),
    };
    measure_alloc("alloc_legacy_selector", 1_000, || {
        let selected = select_nir_output_from_pcode(
            black_box(&small),
            black_box(&binary),
            0x140001000,
            "sub_140001000",
            NirEngineMode::Legacy,
            None,
            NirRenderOptions::default(),
        )
        .unwrap();
        black_box(selected.fell_back);
    });
    measure_alloc("alloc_decompile_prebuilt_request", 500, || {
        let result =
            decompile_prebuilt_pcode(black_box(&small), black_box(&alloc_request)).unwrap();
        black_box((result.code.is_some(), result.routing.engine_used));
    });
}
