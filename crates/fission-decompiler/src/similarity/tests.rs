use super::*;
use fission_pcode::{PcodeBasicBlock, PcodeOpcode};

fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn const_vn(val: i64, size: u32) -> Varnode {
    Varnode::constant(val, size)
}

fn index_document(
    binary_hash: &str,
    binary_path: &str,
    function_address: u64,
    function_name: &str,
    language_id: &str,
    features: &[u32],
) -> SimilarityIndexDocument {
    SimilarityIndexDocument {
        binary_hash: binary_hash.into(),
        binary_path: binary_path.into(),
        function_address,
        function_name: function_name.into(),
        aliases: Vec::new(),
        language_id: language_id.into(),
        features: features.into(),
        feature_provenance: None,
    }
}

fn local_operation_provenance(features: &[u32]) -> SimilarityFeatureProvenance {
    SimilarityFeatureProvenance::for_features(
        features,
        &vec![SimilarityFeatureFamily::LocalOperation; features.len()],
    )
    .expect("one local-operation family per feature")
}

/// `t = r + 1; r = <value>`: a read that comes before the only write to
/// `r` in the function. The read sees `r`'s value on entry, whatever the
/// later write stores.
fn read_then_overwrite(overwrite_with: i64) -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1000,
                    output: Some(varnode(1, 0x100, 4)),
                    inputs: vec![varnode(2, 0x20, 4), const_vn(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1004,
                    output: Some(varnode(2, 0x20, 4)),
                    inputs: vec![const_vn(overwrite_with, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1008,
                    output: None,
                    inputs: vec![varnode(1, 0x100, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    }
}

#[test]
fn a_read_does_not_depend_on_a_write_that_comes_after_it() {
    // The refined hash of op 0 covers its input's definer. Op 0 reads `r`
    // before anything in the function writes it, so changing what a later
    // op writes to `r` cannot change it.
    let refined_of_first_op = |function: &PcodeFunction| {
        let extracted = extract_function_features_with_provenance(function);
        let n = function.blocks[0].ops.len();
        // local operation hashes come first, then the refined ones.
        extracted.features[n]
    };
    assert_eq!(
        refined_of_first_op(&read_then_overwrite(0)),
        refined_of_first_op(&read_then_overwrite(0x4000_0000)),
    );
}

fn simple_add_function(reg_offset: u64) -> PcodeFunction {
    // out = reg_offset_var + 5; return out
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1000,
                    output: Some(varnode(1, 0x100, 4)),
                    inputs: vec![varnode(2, reg_offset, 4), const_vn(5, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x1004,
                    output: None,
                    inputs: vec![varnode(1, 0x100, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    }
}

fn different_function() -> PcodeFunction {
    // out = reg - reg2; store out; return
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x2000,
                    output: Some(varnode(1, 0x200, 8)),
                    inputs: vec![varnode(2, 0x38, 8), varnode(2, 0x40, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x2004,
                    output: None,
                    inputs: vec![varnode(3, 0, 8), const_vn(0x30, 8), varnode(1, 0x200, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x2008,
                    output: None,
                    inputs: vec![],
                    asm_mnemonic: None,
                },
            ],
        }],
    }
}

#[test]
fn identical_functions_score_near_one() {
    let f1 = simple_add_function(0x38);
    let f2 = simple_add_function(0x38);
    let feat1 = extract_function_features(&f1);
    let feat2 = extract_function_features(&f2);
    let mut corpus = SimilarityCorpus::new();
    corpus.add("f1", feat1);
    corpus.add("f2", feat2);
    let results = corpus.most_similar_to("f1", 5);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0, "f2");
    assert!(
        results[0].1 > 0.99,
        "expected near-1.0 similarity for identical functions, got {}",
        results[0].1
    );
}

#[test]
fn same_shape_different_register_still_scores_high() {
    // Same operation shape (IntAdd reg+const, then Return), but the
    // input register lives at a different offset -- like the same
    // source function compiled with a different register allocation.
    let f1 = simple_add_function(0x38);
    let f2 = simple_add_function(0x40);
    let feat1 = extract_function_features(&f1);
    let feat2 = extract_function_features(&f2);
    let mut corpus = SimilarityCorpus::new();
    corpus.add("f1", feat1);
    corpus.add("f2", feat2);
    let results = corpus.most_similar_to("f1", 5);
    assert_eq!(results[0].0, "f2");
    assert!(
        results[0].1 > 0.5,
        "expected shape-similarity to survive a register rename, got {}",
        results[0].1
    );
}

#[test]
fn feature_extraction_keeps_local_and_refined_radii() {
    let function = simple_add_function(0x38);
    let local_only = extract_function_features_with_iterations(&function, 0, 0);
    let local_and_refined = extract_function_features_with_iterations(&function, 1, 1);

    assert_eq!(local_only.len(), 3); // two operations and one block
    assert_eq!(local_and_refined.len(), 6);
    assert!(local_and_refined.contains(&fold_to_u32(local_op_hash(&function.blocks[0].ops[0]))));
    assert!(local_and_refined.contains(&fold_to_u32(local_block_hash(&function.blocks[0]))));
}

#[test]
fn feature_provenance_preserves_the_existing_flat_feature_multiset() {
    let function = simple_add_function(0x38);
    let extracted = extract_function_features_with_provenance(&function);
    let existing = extract_function_features_with_iterations(&function, 4, 2);
    let mut expected = existing.clone();
    expected.sort_unstable();

    assert_eq!(extracted.features, existing);
    let mut actual = extracted.features.clone();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    let families: Vec<_> = (0..extracted.provenance.feature_count)
        .map(|index| extracted.provenance.family_at(index).expect("family tag"))
        .collect();
    for (family, expected_count) in [
        (SimilarityFeatureFamily::LocalOperation, 2),
        (SimilarityFeatureFamily::RefinedDataflowOperation, 2),
        (SimilarityFeatureFamily::LocalBlock, 1),
        (SimilarityFeatureFamily::RefinedControlFlowBlock, 1),
    ] {
        assert_eq!(
            families.iter().filter(|actual| **actual == family).count(),
            expected_count
        );
    }
    assert!(extracted.provenance.matches_features(&extracted.features));
}

#[test]
fn dissimilar_functions_score_lower_than_identical() {
    let f1a = simple_add_function(0x38);
    let f1b = simple_add_function(0x38);
    let f2 = different_function();
    let feat1a = extract_function_features(&f1a);
    let feat1b = extract_function_features(&f1b);
    let feat2 = extract_function_features(&f2);
    let mut corpus = SimilarityCorpus::new();
    corpus.add("f1a", feat1a);
    corpus.add("f1b", feat1b);
    corpus.add("f2", feat2);
    let identical_score = compare(
        &WeightedVector::from_raw_features(
            extract_function_features(&simple_add_function(0x38)),
            &corpus.idf,
        ),
        &WeightedVector::from_raw_features(
            extract_function_features(&simple_add_function(0x38)),
            &corpus.idf,
        ),
    );
    let different_score = compare(
        &WeightedVector::from_raw_features(
            extract_function_features(&simple_add_function(0x38)),
            &corpus.idf,
        ),
        &WeightedVector::from_raw_features(
            extract_function_features(&different_function()),
            &corpus.idf,
        ),
    );
    assert!(
        identical_score > different_score,
        "identical={identical_score} different={different_score}"
    );
}

#[test]
fn empty_function_yields_no_features() {
    let empty = PcodeFunction { blocks: vec![] };
    assert!(extract_function_features(&empty).is_empty());
    let extracted = extract_function_features_with_provenance(&empty);
    assert!(extracted.features.is_empty());
    assert!(extracted.provenance.matches_features(&extracted.features));
}

#[test]
fn cross_binary_index_is_versioned_deterministic_and_round_trips() {
    let mut index = SimilarityIndex::new();
    assert!(index.is_compatible());
    assert!(index.upsert(index_document(
        "hash-b",
        "b.elf",
        0x2000,
        "same_name",
        "ARM:LE:32:v8",
        &[3, 1, 2],
    )));
    assert!(index.upsert(index_document(
        "hash-a",
        "a.elf",
        0x1000,
        "same_name",
        "x86:LE:64:default",
        &[1, 2, 3],
    )));

    assert_eq!(index.documents[0].binary_hash, "hash-a");
    assert_eq!(index.documents[0].features, vec![1, 2, 3]);
    assert!(!index.upsert(index_document(
        "hash-a",
        "moved/a.elf",
        0x1000,
        "renamed",
        "x86:LE:64:default",
        &[1, 2, 3],
    )));
    assert_eq!(index.len(), 2);
    assert_eq!(index.documents[0].binary_path, "moved/a.elf");

    let json = serde_json::to_string_pretty(&index).expect("serialize index");
    let decoded: SimilarityIndex = serde_json::from_str(&json).expect("deserialize index");
    assert_eq!(decoded, index);
    assert_eq!(
        serde_json::to_string_pretty(&decoded).expect("serialize again"),
        json,
        "serialization should be stable after canonical upsert ordering"
    );
}

#[test]
fn optional_feature_provenance_round_trips_in_the_index() {
    let mut document = index_document(
        "hash-with-provenance",
        "candidate.elf",
        0x1000,
        "candidate",
        "x86:LE:64:default",
        &[3, 1, 2],
    );
    document.feature_provenance = Some(local_operation_provenance(&[3, 1, 2]));
    let mut index = SimilarityIndex::new();
    index.upsert(document);

    let serialized = serde_json::to_string(&index).expect("serialize index v2");
    assert_eq!(index.format_version(), SIMILARITY_INDEX_VERSION);
    let decoded: SimilarityIndex = serde_json::from_str(&serialized).expect("read index v2");
    assert_eq!(decoded, index);
    assert_eq!(decoded.documents()[0].features, vec![1, 2, 3]);
    assert_eq!(
        decoded.documents()[0]
            .feature_provenance
            .as_ref()
            .expect("stored provenance")
            .families_for(1, &decoded.documents()[0].features),
        vec![SimilarityFeatureFamily::LocalOperation]
    );
}

#[test]
fn packed_provenance_is_compact_and_stays_aligned_when_features_are_sorted() {
    let features = [9, 3, 9, 1, 3];
    let families = [
        SimilarityFeatureFamily::LocalOperation,
        SimilarityFeatureFamily::RefinedDataflowOperation,
        SimilarityFeatureFamily::LocalBlock,
        SimilarityFeatureFamily::RefinedDataflowOperation,
        SimilarityFeatureFamily::RefinedControlFlowBlock,
    ];
    let provenance =
        SimilarityFeatureProvenance::for_features(&features, &families).expect("aligned tags");
    assert_eq!(provenance.family_tags_hex.len(), features.len().div_ceil(2));
    assert!(provenance.matches_features(&features));
    assert!(!provenance.matches_features(&[3, 9, 9, 1, 3]));

    let serialized = serde_json::to_string(&provenance).expect("serialize packed tags");
    let decoded: SimilarityFeatureProvenance =
        serde_json::from_str(&serialized).expect("deserialize packed tags");
    assert_eq!(decoded, provenance);
    assert!(serialized.contains("\"family_tags_hex\":\""));

    let mut document = index_document(
        "packed-provenance",
        "packed.elf",
        0x1000,
        "packed",
        "x86:LE:64:default",
        &features,
    );
    document.feature_provenance = Some(provenance);
    let mut index = SimilarityIndex::new();
    index.upsert(document);
    let document = &index.documents()[0];
    assert_eq!(document.features, vec![1, 3, 3, 9, 9]);
    let provenance = document.feature_provenance.as_ref().expect("stored tags");
    assert_eq!(
        provenance.families_for(3, &document.features),
        vec![
            SimilarityFeatureFamily::RefinedDataflowOperation,
            SimilarityFeatureFamily::RefinedControlFlowBlock,
        ]
    );
    assert_eq!(
        provenance.families_for(9, &document.features),
        vec![
            SimilarityFeatureFamily::LocalOperation,
            SimilarityFeatureFamily::LocalBlock,
        ]
    );
    assert_eq!(
        feature_provenance_status(Some(provenance), &document.features),
        SimilarityFeatureProvenanceStatus::Complete
    );
}

#[test]
fn unsupported_feature_provenance_encoding_is_not_reported_as_complete() {
    let features = [1, 2];
    let mut provenance = local_operation_provenance(&features);
    provenance.encoding_version += 1;
    assert_eq!(
        feature_provenance_status(Some(&provenance), &features),
        SimilarityFeatureProvenanceStatus::Unsupported
    );
}

/// Features from before reads linked to earlier writes only mean something
/// to the extraction that made them.
#[test]
fn an_index_built_by_the_older_extraction_is_incompatible() {
    let old: SimilarityIndex =
        serde_json::from_str(r#"{"format_version": 2, "documents": []}"#).expect("read v2");
    assert!(!old.is_compatible());
}

#[test]
fn index_without_provenance_stays_queryable_and_reports_unavailable() {
    let legacy = r#"{
            "format_version": 3,
            "documents": [{
                "binary_hash": "legacy-hash",
                "binary_path": "legacy.elf",
                "function_address": 4096,
                "function_name": "legacy_candidate",
                "aliases": [],
                "language_id": "x86:LE:64:default",
                "features": [1, 2]
            }]
        }"#;
    let index: SimilarityIndex =
        serde_json::from_str(legacy).expect("read index without provenance");
    let query = [1, 2];
    let query_provenance = local_operation_provenance(&query);
    let result = index
        .query_top_k_with_evidence(&query, Some(&query_provenance), None, 1)
        .pop()
        .expect("legacy candidate");

    assert!(index.is_compatible());
    assert!((result.hit.score - 1.0).abs() < 1e-12);
    assert_eq!(
        result.explanation.query_feature_provenance,
        SimilarityFeatureProvenanceStatus::Complete
    );
    assert_eq!(
        result.explanation.candidate_feature_provenance,
        SimilarityFeatureProvenanceStatus::Unavailable
    );
    assert!(
        result.explanation.top_contributors[0]
            .candidate_families
            .is_empty()
    );
}

#[test]
fn inconsistent_feature_provenance_is_never_used_as_match_evidence() {
    let mut candidate = index_document(
        "inconsistent",
        "inconsistent.elf",
        0x1800,
        "candidate",
        "x86:LE:64:default",
        &[1, 2],
    );
    candidate.feature_provenance = Some(local_operation_provenance(&[1, 99]));
    let mut index = SimilarityIndex::new();
    index.upsert(candidate);
    let query = [1, 2];
    let query_provenance = local_operation_provenance(&query);
    let result = index
        .query_top_k_with_evidence(&query, Some(&query_provenance), None, 1)
        .pop()
        .expect("candidate result");

    assert_eq!(
        result.explanation.candidate_feature_provenance,
        SimilarityFeatureProvenanceStatus::Inconsistent
    );
    assert!(
        result
            .explanation
            .top_contributors
            .iter()
            .all(|contributor| contributor.candidate_families.is_empty())
    );
}

#[test]
fn score_evidence_reconciles_exact_and_partial_overlap() {
    let query_features = [1, 2, 2, 4];
    let query_provenance = SimilarityFeatureProvenance::for_features(
        &query_features,
        &[
            SimilarityFeatureFamily::LocalOperation,
            SimilarityFeatureFamily::LocalOperation,
            SimilarityFeatureFamily::LocalOperation,
            SimilarityFeatureFamily::RefinedDataflowOperation,
        ],
    )
    .expect("query provenance aligned with features");
    let mut exact = index_document(
        "exact",
        "exact.elf",
        0x1000,
        "exact_candidate",
        "x86:LE:64:default",
        &query_features,
    );
    exact.feature_provenance = Some(
        SimilarityFeatureProvenance::for_features(
            &query_features,
            &[
                SimilarityFeatureFamily::LocalOperation,
                SimilarityFeatureFamily::LocalOperation,
                SimilarityFeatureFamily::RefinedDataflowOperation,
                SimilarityFeatureFamily::RefinedDataflowOperation,
            ],
        )
        .expect("candidate provenance aligned with features"),
    );
    let mut partial = index_document(
        "partial",
        "partial.elf",
        0x2000,
        "partial_candidate",
        "x86:LE:64:default",
        &[1, 8],
    );
    partial.feature_provenance = Some(local_operation_provenance(&[1, 8]));
    let mut index = SimilarityIndex::new();
    index.upsert_many([exact, partial]);

    let results =
        index.query_top_k_with_evidence(&query_features, Some(&query_provenance), None, 2);
    let exact = results
        .iter()
        .find(|result| result.hit.binary_hash == "exact")
        .expect("exact overlap");
    let partial = results
        .iter()
        .find(|result| result.hit.binary_hash == "partial")
        .expect("partial overlap");

    assert!((exact.hit.score - 1.0).abs() < 1e-12);
    assert_eq!(exact.explanation.shared_fingerprint_count, 3);
    assert_eq!(
        exact.explanation.query_feature_provenance,
        SimilarityFeatureProvenanceStatus::Complete
    );
    assert_eq!(
        exact.explanation.candidate_feature_provenance,
        SimilarityFeatureProvenanceStatus::Complete
    );
    let repeated = exact
        .explanation
        .top_contributors
        .iter()
        .find(|contributor| contributor.fingerprint == 2)
        .expect("repeated fingerprint");
    assert_eq!(
        repeated.query_families,
        vec![SimilarityFeatureFamily::LocalOperation]
    );
    assert_eq!(
        repeated.candidate_families,
        vec![
            SimilarityFeatureFamily::LocalOperation,
            SimilarityFeatureFamily::RefinedDataflowOperation,
        ]
    );

    assert_eq!(partial.explanation.shared_fingerprint_count, 1);
    assert!(partial.hit.score < exact.hit.score);
    for result in [&exact, &partial] {
        let recomputed = result.explanation.numerator
            / (result.explanation.query_l2_norm * result.explanation.candidate_l2_norm);
        assert!((recomputed - result.hit.score).abs() < 1e-12);
        let visible: f64 = result
            .explanation
            .top_contributors
            .iter()
            .map(|contributor| contributor.numerator_contribution)
            .sum();
        assert!(
            (visible + result.explanation.omitted_numerator_contribution
                - result.explanation.numerator)
                .abs()
                < 1e-12
        );
    }
}

#[test]
fn score_evidence_reports_no_overlap_without_inventing_provenance() {
    let mut candidate = index_document(
        "unrelated",
        "unrelated.elf",
        0x3000,
        "unrelated",
        "x86:LE:64:default",
        &[90, 91],
    );
    candidate.feature_provenance = Some(local_operation_provenance(&[90, 91]));
    let mut index = SimilarityIndex::new();
    index.upsert(candidate);
    let query = [1, 2];
    let query_provenance = local_operation_provenance(&query);
    let result = index
        .query_top_k_with_evidence(&query, Some(&query_provenance), None, 1)
        .pop()
        .expect("zero-score candidate retained for top-k");

    assert_eq!(result.hit.score, 0.0);
    assert_eq!(result.explanation.numerator, 0.0);
    assert_eq!(result.explanation.shared_fingerprint_count, 0);
    assert!(result.explanation.top_contributors.is_empty());
    assert!(result.explanation.normalization_defined);
}

#[test]
fn top_contributors_are_bounded_and_ties_are_deterministic() {
    let features: Vec<_> = (1..=10).collect();
    let mut candidate = index_document(
        "tied",
        "tied.elf",
        0x4000,
        "tied_candidate",
        "x86:LE:64:default",
        &features,
    );
    candidate.feature_provenance = Some(local_operation_provenance(&features));
    let mut index = SimilarityIndex::new();
    index.upsert(candidate);
    let query_provenance = local_operation_provenance(&features);
    let prepared = index.prepare_search();

    let first = prepared.query_top_k_with_evidence(&features, Some(&query_provenance), None, 1);
    let second = prepared.query_top_k_with_evidence(&features, Some(&query_provenance), None, 1);
    let explanation = &first[0].explanation;
    assert_eq!(first, second);
    assert_eq!(explanation.shared_fingerprint_count, 10);
    assert_eq!(
        explanation.top_contributors.len(),
        MAX_EXPLAINED_FINGERPRINTS
    );
    assert_eq!(explanation.omitted_contributor_count, 5);
    assert!(
        explanation
            .top_contributors
            .windows(2)
            .all(|pair| pair[0].fingerprint < pair[1].fingerprint)
    );
    let reported: f64 = explanation
        .top_contributors
        .iter()
        .map(|contributor| contributor.numerator_contribution)
        .sum();
    assert!(
        (reported + explanation.omitted_numerator_contribution - explanation.numerator).abs()
            < 1e-12
    );
}

#[test]
fn cross_binary_index_serialization_is_insertion_order_independent() {
    let documents = [
        index_document(
            "hash-b",
            "b.elf",
            0x2000,
            "function_b",
            "AARCH64:LE:64:v8A",
            &[3, 1, 2],
        ),
        index_document(
            "hash-a",
            "a.elf",
            0x1000,
            "function_a",
            "x86:LE:64:default",
            &[6, 4, 5],
        ),
    ];
    let mut forward = SimilarityIndex::new();
    forward.upsert_many(documents.clone());

    let mut reversed = SimilarityIndex::new();
    reversed.upsert_many(documents.into_iter().rev().map(|mut document| {
        document.features.reverse();
        document
    }));

    assert_eq!(
        serde_json::to_vec(&forward).expect("serialize forward index"),
        serde_json::to_vec(&reversed).expect("serialize reversed index")
    );
}

#[test]
fn cross_binary_query_ranks_other_architecture_and_excludes_source_identity() {
    let mut index = SimilarityIndex::new();
    index.upsert(index_document(
        "same-binary",
        "source.elf",
        0x1000,
        "source_function",
        "x86:LE:64:default",
        &[1, 2, 3],
    ));
    index.upsert(index_document(
        "other-binary",
        "arm.elf",
        0x8000,
        "candidate",
        "AARCH64:LE:64:v8A",
        &[1, 2, 3],
    ));
    index.upsert(index_document(
        "unrelated-binary",
        "unrelated.elf",
        0x9000,
        "unrelated",
        "x86:LE:64:default",
        &[90, 91],
    ));

    let prepared = index.prepare_search();
    let exclude = Some(("same-binary", "x86:LE:64:default", 0x1000));
    let results = prepared.query_top_k(&[1, 2, 3], exclude, 1);
    let rebuilt_results = index.query_top_k(&[1, 2, 3], exclude, 1);
    assert_eq!(results, rebuilt_results);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].binary_hash, "other-binary");
    assert_eq!(results[0].function_address, 0x8000);
    assert_eq!(results[0].language_id, "AARCH64:LE:64:v8A");
    assert!(results[0].score > 0.99);
    assert!(
        results
            .iter()
            .all(|hit| { hit.binary_hash != "same-binary" || hit.function_address != 0x1000 })
    );
}

#[test]
fn prepared_search_matches_exhaustive_scores_with_duplicates_and_ties() {
    let mut index = SimilarityIndex::new();
    for (hash, address, features) in [
        ("binary-c", 0x3000, vec![1, 2, 2, 5]),
        ("binary-a", 0x1000, vec![1, 1, 2]),
        ("binary-b", 0x2000, vec![2, 1, 1]),
        ("binary-d", 0x4000, vec![1, 9]),
        ("binary-e", 0x5000, vec![88, 89]),
    ] {
        index.upsert(index_document(
            hash,
            "corpus.elf",
            address,
            "candidate",
            "x86:LE:64:default",
            &features,
        ));
    }

    let query_features = [2, 1, 1, 42];
    let excluded = Some(("binary-a", "x86:LE:64:default", 0x1000));
    let prepared = index.prepare_search();
    let actual = prepared.query_top_k(&query_features, excluded, 4);

    let mut idf = IdfTable::default();
    for document in index.documents() {
        idf.add_sorted_document(&document.features);
    }
    let query = WeightedVector::from_raw_features(query_features.to_vec(), &idf);
    let mut expected: Vec<_> = index
        .documents()
        .iter()
        .enumerate()
        .filter(|(_, document)| {
            excluded
                != Some((
                    document.binary_hash.as_str(),
                    document.language_id.as_str(),
                    document.function_address,
                ))
        })
        .map(|(document_index, document)| {
            let candidate = WeightedVector::from_sorted_features(&document.features, &idf);
            (
                compare(&query, &candidate),
                document.binary_hash.as_str(),
                document.language_id.as_str(),
                document.function_address,
                document_index,
            )
        })
        .collect();
    expected.sort_by(|left, right| {
        right
            .0
            .total_cmp(&left.0)
            .then_with(|| left.1.cmp(right.1))
            .then_with(|| left.2.cmp(right.2))
            .then_with(|| left.3.cmp(&right.3))
            .then_with(|| left.4.cmp(&right.4))
    });
    expected.truncate(4);

    assert_eq!(actual.len(), expected.len());
    for (hit, (score, binary_hash, language_id, address, _)) in actual.iter().zip(expected) {
        assert_eq!(hit.binary_hash, binary_hash);
        assert_eq!(hit.language_id, language_id);
        assert_eq!(hit.function_address, address);
        assert_eq!(hit.score, score);
    }
    assert_eq!(actual[0].binary_hash, "binary-b");
    assert_eq!(actual[1].binary_hash, "binary-c");
}

#[test]
fn same_universal_binary_can_index_multiple_architectures_at_one_address() {
    let mut index = SimilarityIndex::new();
    assert!(index.upsert(index_document(
        "fat-binary",
        "universal",
        0x1000,
        "entry_x86",
        "x86:LE:64:default",
        &[1, 2],
    )));
    assert!(index.upsert(index_document(
        "fat-binary",
        "universal",
        0x1000,
        "entry_arm",
        "AARCH64:LE:64:v8A",
        &[1, 2],
    )));
    assert_eq!(index.len(), 2);
    assert!(index.has_unique_identities());
}

#[test]
fn cross_binary_index_rejects_unknown_format_versions() {
    let mut index = SimilarityIndex::new();
    index.format_version += 1;
    assert!(!index.is_compatible());

    index.format_version = 1;
    assert!(
        !index.is_compatible(),
        "v1 hashes use the old feature contract"
    );
}

#[test]
fn duplicate_function_entries_merge_names_without_inflating_update_counts() {
    let mut index = SimilarityIndex::new();
    let (inserted, refreshed) = index.upsert_many([
        index_document(
            "binary",
            "app.elf",
            0x1000,
            "",
            "x86:LE:64:default",
            &[1, 2],
        ),
        index_document(
            "binary",
            "app.elf",
            0x1000,
            "main",
            "x86:LE:64:default",
            &[1, 2],
        ),
        index_document(
            "binary",
            "app.elf",
            0x1000,
            "sub_1000",
            "x86:LE:64:default",
            &[1, 2],
        ),
        index_document(
            "other",
            "other.elf",
            0x2000,
            "helper",
            "AARCH64:LE:64:v8A",
            &[3, 4],
        ),
    ]);
    assert_eq!((inserted, refreshed), (2, 0));
    assert_eq!(index.len(), 2);
    assert_eq!(index.documents[0].function_name, "main");
    assert_eq!(index.documents[0].aliases, vec!["sub_1000"]);

    let (inserted, refreshed) = index.upsert_many([index_document(
        "binary",
        "app.elf",
        0x1000,
        "renamed_main",
        "x86:LE:64:default",
        &[1, 2],
    )]);
    assert_eq!((inserted, refreshed), (0, 1));
    assert_eq!(index.documents[0].function_name, "main");
    assert!(
        index.documents[0]
            .aliases
            .contains(&"renamed_main".to_string())
    );
}
