//! FKB consumer context, resolver and provenance microbenchmarks.
//! Run: cargo bench --profile quick-release -p fission-knowledge --bench throughput

mod common;

use common::{measure, measure_alloc};
use fission_knowledge::{
    BinaryTargetFacts, FKB_SOURCE, FissionKnowledge, KnowledgeApplicationSite, KnowledgeKind,
    KnowledgeRecord, KnowledgeStatus, c_consumer_context, consumer_context_from_binary_facts,
};
use std::hint::black_box;
use std::path::Path;

/// The function in the mini FKB generation with `operand` in its relocation
/// slot. It is long enough outside that slot for its bytes to identify it.
fn mini_function(operand: [u8; 4]) -> Vec<u8> {
    [
        &[0x55, 0x48, 0x89, 0xE5, 0xB8][..],
        &operand,
        &[0x83, 0xC0, 0x01].repeat(9),
        &[0x5D, 0xC3],
    ]
    .concat()
}

fn main() {
    let facts = BinaryTargetFacts {
        format: "ELF64",
        arch_spec: "x86:LE:64:default",
        os: Some("linux"),
        abi: Some("sysv"),
        language: Some("c"),
        ..Default::default()
    };
    let rejected = BinaryTargetFacts { os: None, ..facts };
    assert!(consumer_context_from_binary_facts(&facts).is_some());
    assert!(consumer_context_from_binary_facts(&rejected).is_none());
    measure("context_eligible", 10_000, || {
        consumer_context_from_binary_facts(black_box(&facts))
    });
    measure("context_rejected", 10_000, || {
        consumer_context_from_binary_facts(black_box(&rejected))
    });
    measure_alloc("alloc_context_eligible", 2_000, || {
        consumer_context_from_binary_facts(black_box(&facts))
    });

    // This tiny, synthetic test generation exercises the verified FPK2
    // consumer boundary without an installed FKB or a production corpus.
    // Opening the generation and preparing query inputs are untimed.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini-generation");
    let kb = FissionKnowledge::open(&path).expect("synthetic benchmark generation");
    let context = c_consumer_context();
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    assert_eq!(
        kb.identify_function_bytes(&code, &context).unwrap().len(),
        1
    );
    assert!(kb.resolve_type("mini_struct", &context).unwrap().is_some());
    assert!(
        kb.resolve_prototype("mini_add", &context)
            .unwrap()
            .is_some()
    );
    measure("identify_function_hit", 2_000, || {
        kb.identify_function_bytes(black_box(&code), black_box(&context))
            .unwrap()
    });
    measure("resolve_type_hit", 2_000, || {
        kb.resolve_type(black_box("mini_struct"), black_box(&context))
            .unwrap()
    });
    measure("resolve_prototype_hit", 2_000, || {
        kb.resolve_prototype(black_box("mini_add"), black_box(&context))
            .unwrap()
    });
    measure_alloc("alloc_identify_function_hit", 500, || {
        kb.identify_function_bytes(black_box(&code), black_box(&context))
            .unwrap()
    });
    for size in [32, 256, 4096, 16384] {
        let bytes = vec![0x90; size];
        assert!(
            kb.identify_function_bytes(&bytes, &context)
                .unwrap()
                .is_empty()
        );
        let name = format!("scaling_identify_miss_n{size}");
        measure(&name, 1_000, || {
            kb.identify_function_bytes(black_box(&bytes), black_box(&context))
                .unwrap()
        });
    }

    // Reverse-ordered application sites with duplicates exercise the actual
    // provenance canonicalization path, including allocation of owned data.
    for size in [8, 64, 512, 2048] {
        let sites: Vec<_> = (0..size)
            .rev()
            .map(|i| KnowledgeApplicationSite {
                location: format!("field_{}", i / 2),
                parameter_index: None,
                field_name: None,
                field_offset: Some((i / 2) as u32 * 4),
            })
            .collect();
        let record = KnowledgeRecord::new(
            KnowledgeKind::StructFields,
            KnowledgeStatus::Applied,
            FKB_SOURCE,
        );
        let canonicalize = || {
            black_box(&record)
                .clone()
                .with_applications(black_box(&sites).clone())
        };
        assert_eq!(canonicalize().applications.len(), size / 2);
        measure(&format!("scaling_provenance_n{size}"), 500, canonicalize);
        measure_alloc(&format!("alloc_provenance_n{size}"), 200, canonicalize);
    }
}
