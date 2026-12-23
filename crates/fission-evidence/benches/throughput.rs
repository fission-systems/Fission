//! Microbenchmarks for `fission-evidence` digests, identity, ledger and trace
//! serialization.
//!
//! Run with: `cargo bench --profile quick-release -p fission-evidence --bench throughput`

use fission_evidence::{
    CodeLocation, CodeVersion, Completeness, ContentDigest, DecodeContext, Entity, Evidence,
    EvidenceLedger, FunctionKey, HexBytes, ImageIdentity, Mapping, MappingBacking, MappingTable,
    ObservedTransfer, Predicate, Producer, RuntimeTrace, Scope, SourceKind, SpecContext,
    TransferKind, Value, VerificationStatus,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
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

fn identity() -> ImageIdentity {
    ImageIdentity {
        content: ContentDigest::of(b"synthetic image bytes"),
        address_space: "ram".to_string(),
        spec: SpecContext {
            language_id: "x86:LE:64:default".to_string(),
            compiler_spec_id: Some("gcc".to_string()),
        },
    }
}

fn claim(image: &ImageIdentity, index: u64) -> Evidence {
    let entity = Entity::Function(FunctionKey {
        image: image.clone(),
        entry_offset: 0x1000 + index * 0x40,
        decode: DecodeContext::default(),
    });
    let value = Value::Code(CodeLocation {
        image: image.clone(),
        offset: 0x2000 + index * 0x10,
        version: CodeVersion::of(&[0x90; 16]).expect("non-empty"),
        decode: DecodeContext::default(),
    });
    Evidence {
        entity,
        predicate: Predicate::IndirectCallTarget,
        value,
        source: SourceKind::StaticInference,
        scope: Scope::Image,
        producer: Producer {
            name: "bench".to_string(),
            version: "1.0.0".to_string(),
        },
        dependencies: BTreeSet::new(),
        assumptions: ["synthetic".to_string()].into_iter().collect(),
    }
}

fn build_ledger(image: &ImageIdentity, count: u64) -> EvidenceLedger {
    let mut ledger = EvidenceLedger::default();
    for i in 0..count {
        ledger.insert(claim(image, i)).expect("valid claim");
    }
    ledger
}

struct SyntheticImage {
    identity: ImageIdentity,
    bytes: Vec<u8>,
}

impl fission_evidence::ImageBytes for SyntheticImage {
    fn identity(&self) -> &ImageIdentity {
        &self.identity
    }

    fn bytes(&self, offset: u64, len: usize) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        self.bytes.get(start..start.checked_add(len)?)
    }
}

fn main() {
    let bytes_4k: Vec<u8> = (0..4096).map(|i| (i * 37 % 251) as u8).collect();
    let bytes_256: Vec<u8> = (0..256).map(|i| (i * 11 % 251) as u8).collect();

    measure("content_digest_4k", 5_000, || {
        black_box(ContentDigest::of(black_box(&bytes_4k)));
    });
    let hex_digest = ContentDigest::of(&bytes_4k);
    let hex_text = hex_digest.as_str().to_string();
    measure("content_digest_from_hex", 20_000, || {
        black_box(ContentDigest::from_blake3_hex(black_box(&hex_text[7..])).expect("valid hex"));
    });

    let image = identity();
    measure("image_identity_serialize", 20_000, || {
        black_box(serde_json::to_string(black_box(&image)).expect("serialize"));
    });
    measure("code_version_of_256", 20_000, || {
        black_box(CodeVersion::of(black_box(&bytes_256)));
    });

    let sample_claim = claim(&image, 0);
    measure("evidence_id", 10_000, || {
        black_box(sample_claim.id());
    });
    measure("evidence_validate", 20_000, || {
        black_box(sample_claim.validate().is_ok());
    });

    let mut ledger = EvidenceLedger::default();
    let first_id = sample_claim.id();
    for i in 0..64u64 {
        ledger.insert(claim(&image, i)).expect("valid claim");
    }
    ledger
        .record(fission_evidence::StatusEvent {
            target: first_id.clone(),
            change: fission_evidence::StatusChange::Verification(
                VerificationStatus::ObservedAgreement,
            ),
            by: Producer {
                name: "bench".to_string(),
                version: "1.0.0".to_string(),
            },
        })
        .expect("record event");
    let ledger_json = ledger.to_json().expect("serialize ledger");

    let duplicate_claim = claim(&image, 0);
    measure("ledger_insert_duplicate", 10_000, || {
        black_box(
            ledger
                .insert(black_box(duplicate_claim.clone()))
                .expect("insert duplicate"),
        );
    });
    measure("ledger_to_json_64", 200, || {
        black_box(ledger.to_json().expect("serialize ledger").len());
    });
    measure("ledger_from_json_64", 200, || {
        black_box(EvidenceLedger::from_json(black_box(&ledger_json)).expect("parse ledger"));
    });

    let mut transfers = Vec::new();
    for i in 0..32u64 {
        transfers.push(ObservedTransfer {
            kind: if i % 2 == 0 {
                TransferKind::IndirectCall
            } else {
                TransferKind::IndirectJump
            },
            process: 1,
            thread: 1,
            epoch: 0,
            site: 0x401000 + i * 8,
            site_bytes: HexBytes(vec![0xff, 0x15, 0x00, 0x10, 0x40, 0x00]),
            target: 0x402000 + i * 0x10,
            target_bytes: HexBytes(vec![0x55, 0x48, 0x89, 0xe5, 0xc3]),
            decode: DecodeContext::default(),
            count: i + 1,
        });
    }
    let trace = RuntimeTrace {
        schema: fission_evidence::RUNTIME_TRACE_SCHEMA.to_string(),
        producer: Producer {
            name: "bench".to_string(),
            version: "1.0.0".to_string(),
        },
        image: image.clone(),
        inputs: ContentDigest::of(b"inputs"),
        mappings: vec![
            Mapping {
                start: 0x400000,
                size: 0x10000,
                from_epoch: 0,
                until_epoch: None,
                backing: MappingBacking::Image {
                    image: image.clone(),
                    image_offset: 0,
                },
            },
            Mapping {
                start: 0x500000,
                size: 0x1000,
                from_epoch: 0,
                until_epoch: None,
                backing: MappingBacking::Anonymous,
            },
        ],
        transfers,
        completeness: Completeness {
            guest_finished: true,
            stop_reason: "exit".to_string(),
            dropped_transfers: 0,
        },
    };
    let trace_json = trace.to_json().expect("serialize trace");

    measure("trace_to_json_32", 500, || {
        black_box(trace.to_json().expect("serialize trace").len());
    });
    measure("trace_from_json_32", 500, || {
        black_box(RuntimeTrace::from_json(black_box(&trace_json)).expect("parse trace"));
    });
    measure("trace_run_id", 2_000, || {
        black_box(trace.run_id());
    });

    let mut table = MappingTable::default();
    let mapping = Mapping {
        start: 0x400000,
        size: 0x10000,
        from_epoch: 0,
        until_epoch: None,
        backing: MappingBacking::Image {
            image: image.clone(),
            image_offset: 0,
        },
    };
    table.map(mapping).expect("mapping");
    measure("mapping_lookup", 50_000, || {
        black_box(table.lookup(black_box(0x401234), 0).is_some());
    });

    let image_bytes = SyntheticImage {
        identity: image.clone(),
        bytes: vec![0xcc; 0x20000],
    };
    let at = fission_evidence::RuntimeLocation {
        run: fission_evidence::RunId(ContentDigest::of(b"run")),
        process: 1,
        thread: 1,
        epoch: 0,
        address: 0x401000,
    };
    let observed = [0xcc; 16];
    measure("attribute_image_code", 20_000, || {
        black_box(fission_evidence::attribute(
            at.clone(),
            black_box(&observed),
            DecodeContext::default(),
            &table,
            &image_bytes,
        ));
    });

    for (len, iters) in [(1024usize, 10_000usize), (4096, 2_000), (16384, 500)] {
        let scaled_bytes: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
        let name = format!("scaling_content_digest_n{len}");
        measure(&name, iters, || {
            black_box(ContentDigest::of(black_box(&scaled_bytes)));
        });
    }
    for (entries, iters) in [(8u64, 1_000usize), (32, 500), (128, 100)] {
        let scaled_ledger = build_ledger(&image, entries);
        let scaled_json = scaled_ledger.to_json().expect("serialize scaled ledger");
        let name = format!("scaling_ledger_to_json_n{entries}");
        measure(&name, iters, || {
            black_box(
                scaled_ledger
                    .to_json()
                    .expect("serialize scaled ledger")
                    .len(),
            );
        });
        let name = format!("scaling_ledger_from_json_n{entries}");
        measure(&name, iters, || {
            black_box(
                EvidenceLedger::from_json(black_box(&scaled_json)).expect("parse scaled ledger"),
            );
        });
    }

    measure_alloc("alloc_content_digest_4k", 1_000, || {
        black_box(ContentDigest::of(black_box(&bytes_4k)));
    });
    measure_alloc("alloc_evidence_id", 1_000, || {
        black_box(sample_claim.id());
    });
    measure_alloc("alloc_ledger_to_json_64", 100, || {
        black_box(ledger.to_json().expect("serialize ledger").len());
    });
    measure_alloc("alloc_trace_to_json_32", 200, || {
        black_box(trace.to_json().expect("serialize trace").len());
    });
}
