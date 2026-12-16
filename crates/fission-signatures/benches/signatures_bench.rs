//! Microbenchmarks for `fission-signatures` signature parsing and matching,
//! relation validation, Ghidra pattern parsing/matching, and FID hash lookups.
//!
//! All data is synthetic and constructed in-code.
//!
//! Run with: `cargo bench --profile quick-release -p fission-signatures --bench signatures_bench`

use fission_signatures::fidbf::{FidRelationContext, FidbfRelationType, relation_smash};
use fission_signatures::ghidra_patterns::{parse_data_string, parse_ghidra_pattern_xml};
use fission_signatures::{
    CallGraphView, FidbfDatabase, FidbfFunction, FidbfLibrary, FidbfRelation, FunctionSignature,
    PatternByte, validate_relation,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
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

struct VecGraph {
    callees: HashSet<String>,
    callers: HashSet<String>,
}

impl CallGraphView for VecGraph {
    fn has_callee_named(&self, _function: u64, name: &str) -> bool {
        self.callees.contains(name)
    }

    fn has_caller_named(&self, _function: u64, name: &str) -> bool {
        self.callers.contains(name)
    }
}

fn synthetic_hex_pattern() -> String {
    synthetic_hex_pattern_len(48)
}

fn synthetic_hex_pattern_len(bytes: usize) -> String {
    let mut tokens = Vec::with_capacity(bytes);
    for i in 0..bytes as u32 {
        if i % 7 == 3 {
            tokens.push("??".to_string());
        } else {
            tokens.push(format!("{:02X}", (i * 37 + 11) & 0xff));
        }
    }
    tokens.join(" ")
}

fn synthetic_function_bytes(sig: &FunctionSignature) -> Vec<u8> {
    let mut bytes = vec![0x90u8; 256];
    for (i, pat) in sig.pattern.iter().enumerate() {
        bytes[i] = if pat.is_wildcard() { 0xAA } else { pat.value };
    }
    bytes
}

fn synthetic_ghidra_xml() -> String {
    synthetic_ghidra_xml_with(32, 16)
}

fn synthetic_ghidra_xml_with(standalone: u32, pairs: u32) -> String {
    let mut xml = String::from("<patternlist>\n");
    for i in 0..standalone {
        xml.push_str(&format!(
            "  <pattern>\n    <data>0x{:08x} 0x{:04x} 0xff 0x55</data>\n    <funcstart after=\"defined\" thunk=\"false\"/>\n  </pattern>\n",
            (0x554889e5u32).wrapping_add(i * 3),
            0x8b00 + (i & 0xff),
        ));
    }
    for i in 0..pairs {
        xml.push_str(&format!(
            "  <patternpairs totalbits=\"32\" postbits=\"24\">\n    <prepatterns><data>0xcc</data></prepatterns>\n    <postpatterns>\n      <data>0x{:06x} 0x{:02x}</data>\n      <align mark=\"0\" bits=\"2\"/>\n      <funcstart/>\n    </postpatterns>\n  </patternpairs>\n",
            0x4883ec + i,
            i & 0xff,
        ));
    }
    xml.push_str("</patternlist>");
    xml
}

fn synthetic_fid_db() -> FidbfDatabase {
    let library = FidbfLibrary {
        key: 1,
        family_name: "BenchLib".to_string(),
        version: "1.0".to_string(),
        variant: String::new(),
        ghidra_version: "11.0".to_string(),
        language_id: "x86:LE:64:default".to_string(),
        language_version: 1,
        language_minor_version: 0,
        compiler_spec_id: "gcc".to_string(),
    };
    let mut functions = Vec::new();
    let mut relations = Vec::new();
    for i in 0..128i64 {
        let full_hash = 0x1000_0000_0000_0000u64.wrapping_add(i as u64 * 0x1_0001);
        let specific_hash = full_hash ^ 0x55aa_55aa;
        functions.push(FidbfFunction {
            key: i + 1,
            library_id: 1,
            name: format!("bench_func_{i}"),
            full_hash,
            specific_hash,
            code_unit_size: 12 + (i as u32 % 16),
            entry_point: 0,
            has_terminator: true,
            specific_hash_additional_size: 0,
            domain_path: "libbench.so".to_string(),
            flags: 0,
            auto_pass: false,
            auto_fail: false,
            force_specific: false,
            force_relation: false,
        });
        if i + 1 < 128 {
            relations.push(FidbfRelation {
                key: relation_smash(i + 1, full_hash + 0x1_0001),
                relation_type: FidbfRelationType::Superior,
            });
            relations.push(FidbfRelation {
                key: relation_smash(i + 1, full_hash.wrapping_sub(0x1_0001)),
                relation_type: FidbfRelationType::Inferior,
            });
        }
    }
    FidbfDatabase::new(
        "synthetic.fidbf".to_string(),
        vec![library],
        functions,
        relations,
    )
}

fn main() {
    let hex_pattern = synthetic_hex_pattern();
    measure("signature_parse_hex_48", 100_000, || {
        let sig =
            FunctionSignature::try_from_hex(black_box("bench"), black_box(&hex_pattern)).unwrap();
        black_box(sig.pattern.len());
    });

    let generic = FunctionSignature::from_hex("bench", &hex_pattern);
    measure("signature_specificity", 500_000, || {
        black_box(generic.specificity());
    });

    let function_bytes = synthetic_function_bytes(&generic);
    measure("signature_match_256b", 2_000_000, || {
        black_box(generic.matches(black_box(&function_bytes)));
    });

    let pat = PatternByte::new(0x5a, 0xf0);
    let hay = [0x5au8; 64];
    measure("pattern_byte_match_64", 2_000_000, || {
        let hits = hay
            .iter()
            .filter(|&&b| black_box(pat).matches(black_box(b)))
            .count();
        black_box(hits);
    });

    let relation_sig = FunctionSignature::from_hex("_malloc_base", "48 89 5C 24")
        .with_callees(&[
            "HeapAlloc",
            "GetProcessHeap",
            "RtlAllocateHeap",
            "VirtualAlloc",
        ])
        .with_callers(&["main", "worker", "init", "dispatch"]);
    let graph = VecGraph {
        callees: HashSet::from(["HeapAlloc".to_string(), "RtlAllocateHeap".to_string()]),
        callers: HashSet::from(["main".to_string(), "worker".to_string()]),
    };
    measure("relation_validate_4x4", 200_000, || {
        let result = validate_relation(black_box(&relation_sig), 0x1000, black_box(&graph));
        black_box(result.confidence);
    });

    measure("ghidra_parse_data_string", 200_000, || {
        let bytes = parse_data_string(black_box("0x554889e5 0x4883ec20 ....00.. 0xff 0x75f8"));
        black_box(bytes.len());
    });

    let xml = synthetic_ghidra_xml();
    let parsed = parse_ghidra_pattern_xml(&xml).unwrap();
    let parsed_len = parsed.len();
    assert!(
        parsed_len >= 48,
        "expected synthetic patterns, got {parsed_len}"
    );
    measure("ghidra_parse_pattern_xml", 1_000, || {
        let patterns = parse_ghidra_pattern_xml(black_box(&xml)).unwrap();
        black_box(patterns.len());
    });

    let scan_data = vec![0x55u8; 256];
    measure("ghidra_pattern_matches", 1_000_000, || {
        let mut hits = 0usize;
        for pat in &parsed {
            if pat.matches(black_box(&scan_data), 0x1000, 0x1010) {
                hits += 1;
            }
        }
        black_box(hits);
    });

    let db = synthetic_fid_db();
    let full_hash = 0x1000_0000_0000_0000u64 + 42 * 0x1_0001;
    let specific_hash = full_hash ^ 0x55aa_55aa;
    measure("fidbf_identify_by_hashes", 500_000, || {
        let matches = db.identify_by_hashes(black_box(full_hash), black_box(specific_hash));
        black_box(matches.len());
    });

    let children = [
        (full_hash + 0x1_0001, 16u16),
        (full_hash + 0x1_0001, 16u16),
        (0xdead, 8u16),
    ];
    let parents = [(full_hash.wrapping_sub(0x1_0001), 12u16), (0xbeef, 4u16)];
    let context = FidRelationContext {
        children: &children,
        parents: &parents,
    };
    measure("fidbf_identify_with_relations", 200_000, || {
        let matches = db.identify_by_hashes_with_relations(
            black_box(full_hash),
            black_box(specific_hash),
            black_box(context),
        );
        black_box(matches.len());
    });

    for len in [16usize, 32, 128] {
        let pattern_hex = synthetic_hex_pattern_len(len);
        let signature =
            FunctionSignature::from_hex("bench_scaled", &pattern_hex).with_min_size(len);
        let bytes = synthetic_function_bytes(&signature);
        let iters = match len {
            16 => 200_000,
            32 => 100_000,
            _ => 40_000,
        };
        let name = format!("scaling_signature_match_nbytes{len}");
        measure(&name, iters, || {
            black_box(signature.matches(black_box(&bytes)));
        });
    }

    for total_patterns in [16u32, 64, 256] {
        let scale_xml = synthetic_ghidra_xml_with(total_patterns / 2, total_patterns / 2);
        let iters = match total_patterns {
            16 => 500,
            64 => 150,
            _ => 40,
        };
        let name = format!("scaling_ghidra_xml_patterns_n{total_patterns}");
        measure(&name, iters, || {
            let patterns = parse_ghidra_pattern_xml(black_box(&scale_xml)).unwrap();
            black_box(patterns.len());
        });
    }

    for n in [4usize, 16, 64] {
        let base = 0x1000_0000_0000_0000u64 + 10 * 0x1_0001;
        let mut scaled_children = Vec::with_capacity(n);
        let mut scaled_parents = Vec::with_capacity(n);
        scaled_children.push((base + 0x1_0001, 16u16));
        scaled_parents.push((base.wrapping_sub(0x1_0001), 12u16));
        for k in 1..n as u64 {
            scaled_children.push((0xdead_0000_0000_0000u64 + k * 17, 4u16));
            scaled_parents.push((0xbeef_0000_0000_0000u64 + k * 19, 3u16));
        }
        let scaled_context = FidRelationContext {
            children: &scaled_children,
            parents: &scaled_parents,
        };
        let scaled_specific = base ^ 0x55aa_55aa;
        let iters = match n {
            4 => 100_000,
            16 => 30_000,
            _ => 8_000,
        };
        let name = format!("scaling_fid_relations_n{n}");
        measure(&name, iters, || {
            let matches = db.identify_by_hashes_with_relations(
                black_box(base),
                black_box(scaled_specific),
                black_box(scaled_context),
            );
            black_box(matches.len());
        });
    }

    measure_alloc("alloc_signature_parse_hex_48", 5_000, || {
        let sig =
            FunctionSignature::try_from_hex(black_box("bench"), black_box(&hex_pattern)).unwrap();
        black_box(sig.pattern.len());
    });
    measure_alloc("alloc_ghidra_parse_data_string", 5_000, || {
        let bytes = parse_data_string(black_box("0x554889e5 0x4883ec20 ....00.. 0xff 0x75f8"));
        black_box(bytes.len());
    });
    measure_alloc("alloc_relation_validate_4x4", 5_000, || {
        let result = validate_relation(black_box(&relation_sig), 0x1000, black_box(&graph));
        black_box(result.confidence);
    });
    measure_alloc("alloc_ghidra_parse_pattern_xml", 100, || {
        let patterns = parse_ghidra_pattern_xml(black_box(&xml)).unwrap();
        black_box(patterns.len());
    });
}
