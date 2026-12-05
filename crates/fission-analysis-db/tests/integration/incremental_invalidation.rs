//! Differential validation of incremental fact invalidation against
//! independent full-scan recomputation, including negative dependencies,
//! overlapping ranges, renames, resource/spec updates, cancellation, and
//! pinned-view reader/writer interleaving.

use fission_analysis_db::{
    AbstainReason, AddressResolution, BinaryMetadata, DerivedResolutionOutcome, FactConfidence,
    FactSource, FunctionId, FunctionKind, FunctionRecord, InvalidationMetrics, InvalidationPolicy,
    IsolationLevel, MemoryBlock, MemoryBlockId, NaturalFactKey, ObservedQueryOutcome,
    PROGRAM_SNAPSHOT_SCHEMA, Permissions, PredicateScope, ProgramSnapshot, ProgramSnapshotBuilder,
    ProgramSnapshotDelta, Provenance, PublishDerivedOutcome, QueryCompleteness, QueryShape,
    RevisionedAddressResolver, SnapshotDeltaError, SnapshotTable, SnapshotUpdateError, SymbolId,
    SymbolKind, SymbolRecord,
};
use std::collections::BTreeSet;
use std::sync::{Arc, Barrier, RwLock};
use std::thread;

fn provenance() -> Provenance {
    Provenance {
        source: FactSource::Loader,
        confidence: FactConfidence::High,
        detail: None,
    }
}

fn binary(language_id: Option<&str>, compiler_spec_id: Option<&str>) -> BinaryMetadata {
    BinaryMetadata {
        content_hash: "deadbeef01".into(),
        format: "ELF".into(),
        bitness: 64,
        image_base: 0x40_0000,
        entry_point: 0x40_1000,
        processor: Some("x86".into()),
        endian: Some("little".into()),
        abi: Some("SystemV".into()),
        language_id: language_id.map(str::to_string),
        compiler_spec_id: compiler_spec_id.map(str::to_string),
        packing: None,
    }
}

fn block(id: u32, name: &str, start: u64, size: u64, execute: bool) -> MemoryBlock {
    MemoryBlock {
        id: MemoryBlockId(id),
        name: name.into(),
        start,
        size,
        virtual_size: size,
        file_offset: start,
        file_size: size,
        permissions: Permissions {
            read: true,
            write: !execute,
            execute,
        },
        provenance: provenance(),
    }
}

fn function(id: u32, name: &str, entry: u64, size: u64, mem_block: Option<u32>) -> FunctionRecord {
    FunctionRecord {
        id: FunctionId(id),
        name: name.into(),
        entry,
        size,
        kind: FunctionKind::Code,
        is_import: false,
        is_export: false,
        is_thunk: false,
        thunk_target: None,
        memory_block: mem_block.map(MemoryBlockId),
        external_library: None,
        provenance: provenance(),
    }
}

fn symbol(id: u32, name: &str, address: u64, kind: SymbolKind) -> SymbolRecord {
    SymbolRecord {
        id: SymbolId(id),
        name: name.into(),
        address,
        kind,
        size: Some(8),
        version: None,
        provenance: provenance(),
    }
}

fn oracle_symbol_kind_priority(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Export => 0,
        SymbolKind::Function => 1,
        SymbolKind::Import => 2,
        SymbolKind::Label => 3,
        SymbolKind::Data => 4,
        SymbolKind::RelocationTarget => 5,
    }
}

/// Independent pure-scan oracle computing [`AddressResolution`] directly from
/// canonical snapshot tables without calling interval indexes or caches.
fn full_recompute_address_resolution(
    snapshot: &ProgramSnapshot,
    resource_config_digest: u64,
    address: u64,
) -> AddressResolution {
    let sized_func = snapshot
        .functions()
        .iter()
        .filter(|func| {
            func.size > 0
                && func.entry <= address
                && func
                    .entry
                    .checked_add(func.size)
                    .is_some_and(|end| address < end)
        })
        .min_by_key(|func| (func.size, func.entry, func.id));

    let matched_func = sized_func.or_else(|| {
        snapshot
            .functions()
            .iter()
            .find(|func| func.size == 0 && func.entry == address)
    });

    let matched_block = snapshot
        .memory_blocks()
        .iter()
        .filter(|blk| {
            blk.start <= address
                && blk
                    .start
                    .checked_add(blk.size)
                    .is_some_and(|end| address < end)
        })
        .min_by_key(|blk| (blk.start, blk.id));

    let symbols: Vec<&SymbolRecord> = snapshot
        .symbols()
        .iter()
        .filter(|sym| sym.address == address)
        .collect();

    let primary_symbol = symbols
        .iter()
        .copied()
        .min_by(|left, right| {
            (oracle_symbol_kind_priority(left.kind), &left.name, left.id).cmp(&(
                oracle_symbol_kind_priority(right.kind),
                &right.name,
                right.id,
            ))
        })
        .map(|sym| sym.name.clone());

    AddressResolution {
        address,
        function_name: matched_func.map(|f| f.name.clone()),
        function_entry: matched_func.map(|f| f.entry),
        function_size: matched_func.map(|f| f.size),
        primary_symbol,
        symbol_names: symbols.into_iter().map(|s| s.name.clone()).collect(),
        memory_block_name: matched_block.map(|b| b.name.clone()),
        executable: matched_block.is_some_and(|b| b.permissions.execute),
        language_id: snapshot.binary().language_id.clone(),
        compiler_spec_id: snapshot.binary().compiler_spec_id.clone(),
        resource_config_digest,
    }
}

fn empty_snapshot() -> ProgramSnapshot {
    ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.into(),
        binary(Some("x86:LE:64:default"), Some("gcc")),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .canonicalize()
    .build()
    .expect("valid empty snapshot")
}

fn assert_resolved_matches_oracle(
    resolver: &mut RevisionedAddressResolver,
    address: u64,
    context: &str,
) -> AddressResolution {
    let outcome = resolver.resolve_address(address, || false);
    let DerivedResolutionOutcome::Resolved(actual) = outcome else {
        panic!("{context}: unexpected abstention: {outcome:?}");
    };
    let expected = full_recompute_address_resolution(
        resolver.current_snapshot(),
        resolver.current_stamp().resource_config_digest,
        address,
    );
    assert_eq!(
        actual, expected,
        "{context}: resolved != oracle at {address:#x}"
    );
    actual
}

#[test]
fn insert_into_empty_range_invalidates_negative_dependencies() {
    let mut resolver = RevisionedAddressResolver::new(
        empty_snapshot(),
        InvalidationPolicy::IntervalAndNegativeAware,
    );
    let addr = 0x40_1020;
    let untouched = 0x40_9000;

    // Step 1: Observe negative dependency tokens on pinned read view before insertion.
    {
        let view = resolver.pin_read_view();
        let comp = view.compute_address_resolution(addr, || false);
        assert_eq!(comp.dependencies.len(), 4);
        assert!(matches!(
            comp.dependencies[1].observed,
            ObservedQueryOutcome::Empty
        ));
        assert!(matches!(
            comp.dependencies[2].observed,
            ObservedQueryOutcome::Empty
        ));
        assert!(matches!(
            comp.dependencies[3].observed,
            ObservedQueryOutcome::Empty
        ));
    }

    let initial = assert_resolved_matches_oracle(&mut resolver, addr, "initial empty");
    assert_eq!(initial.function_name, None);
    assert_eq!(initial.memory_block_name, None);
    assert_eq!(initial.primary_symbol, None);
    let _ = assert_resolved_matches_oracle(&mut resolver, untouched, "untouched empty");

    // Step 2: Insert memory block covering `addr`, while `untouched` remains outside.
    resolver
        .apply_deltas([ProgramSnapshotDelta::AddMemoryBlock(block(
            0, ".text", 0x40_1000, 0x1000, true,
        ))])
        .expect("add .text");

    let after_block = assert_resolved_matches_oracle(&mut resolver, addr, "after block insert");
    assert_eq!(after_block.memory_block_name.as_deref(), Some(".text"));
    assert!(after_block.executable);

    // Step 3: Insert function covering `addr` — must invalidate negative `ContainingPoint`.
    let text_id = resolver.current_snapshot().memory_blocks()[0].id;
    resolver
        .apply_deltas([ProgramSnapshotDelta::AddFunction(function(
            0,
            "entry_fn",
            0x40_1000,
            0x80,
            Some(text_id.0),
        ))])
        .expect("add entry_fn");

    let after_func = assert_resolved_matches_oracle(&mut resolver, addr, "after func insert");
    assert_eq!(after_func.function_name.as_deref(), Some("entry_fn"));

    // Step 4: Insert symbol exactly at `addr` — must invalidate negative `Symbols::Point`.
    resolver
        .apply_deltas([ProgramSnapshotDelta::AddSymbol(symbol(
            0,
            "hot_label",
            addr,
            SymbolKind::Label,
        ))])
        .expect("add hot_label");

    let after_sym = assert_resolved_matches_oracle(&mut resolver, addr, "after sym insert");
    assert_eq!(after_sym.primary_symbol.as_deref(), Some("hot_label"));

    // `untouched` stayed cached across all three deltas because none overlapped `0x40_9000`.
    let hits_before = resolver.metrics().cache_hits;
    let untouched_res = assert_resolved_matches_oracle(&mut resolver, untouched, "untouched hit");
    assert_eq!(untouched_res.function_name, None);
    assert_eq!(resolver.metrics().cache_hits, hits_before + 1);
}

#[test]
fn delete_winner_and_overlap_changes_promote_correct_contender() {
    let snap = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.into(),
        binary(Some("x86:LE:64:default"), Some("gcc")),
        vec![block(0, ".text", 0x1000, 0x2000, true)],
        vec![
            function(0, "outer_fn", 0x1000, 0x200, Some(0)),
            function(1, "inner_fn", 0x1040, 0x40, Some(0)),
            function(2, "alias_zero", 0x1050, 0, Some(0)),
        ],
        vec![
            symbol(0, "data_alias", 0x1050, SymbolKind::Data),
            symbol(1, "export_sym", 0x1050, SymbolKind::Export),
        ],
        Vec::new(),
    )
    .canonicalize()
    .build()
    .expect("valid base");

    let mut resolver =
        RevisionedAddressResolver::new(snap, InvalidationPolicy::IntervalAndNegativeAware);

    // At 0x1050, inner_fn is most specific sized winner; export_sym beats data_alias.
    {
        let view = resolver.pin_read_view();
        let (winner, token) = view.query_function_containing(0x1050);
        assert_eq!(winner.map(|f| f.name.as_str()), Some("inner_fn"));
        assert_eq!(
            token.observed,
            ObservedQueryOutcome::Winner {
                winner: NaturalFactKey::Function {
                    entry: 0x1040,
                    name: "inner_fn".into(),
                    size: 0x40,
                },
                contender_count: 3,
            }
        );
    }

    let r0 = assert_resolved_matches_oracle(&mut resolver, 0x1050, "initial overlap");
    assert_eq!(r0.function_name.as_deref(), Some("inner_fn"));
    assert_eq!(r0.primary_symbol.as_deref(), Some("export_sym"));

    // Delete inner_fn -> outer_fn must be promoted (sized beats zero-size alias_zero).
    let inner_id = resolver
        .current_snapshot()
        .functions()
        .iter()
        .find(|f| f.name == "inner_fn")
        .unwrap()
        .id;
    resolver
        .apply_deltas([ProgramSnapshotDelta::RemoveFunction(inner_id)])
        .expect("remove inner_fn");
    let r1 = assert_resolved_matches_oracle(&mut resolver, 0x1050, "after delete inner_fn");
    assert_eq!(r1.function_name.as_deref(), Some("outer_fn"));

    // Resize outer_fn so it no longer covers 0x1050 -> zero-size alias_zero wins.
    let outer_id = resolver
        .current_snapshot()
        .functions()
        .iter()
        .find(|f| f.name == "outer_fn")
        .unwrap()
        .id;
    resolver
        .apply_deltas([ProgramSnapshotDelta::UpdateFunctionRange {
            id: outer_id,
            entry: 0x1000,
            size: 0x20,
        }])
        .expect("shrink outer_fn");
    let r2 = assert_resolved_matches_oracle(&mut resolver, 0x1050, "after shrink outer_fn");
    assert_eq!(r2.function_name.as_deref(), Some("alias_zero"));
    assert_eq!(r2.function_size, Some(0));

    // Delete alias_zero and export_sym -> function becomes None, symbol demotes to data_alias.
    let alias_id = resolver
        .current_snapshot()
        .functions()
        .iter()
        .find(|f| f.name == "alias_zero")
        .unwrap()
        .id;
    let export_id = resolver
        .current_snapshot()
        .symbols()
        .iter()
        .find(|s| s.name == "export_sym")
        .unwrap()
        .id;
    resolver
        .apply_deltas([
            ProgramSnapshotDelta::RemoveFunction(alias_id),
            ProgramSnapshotDelta::RemoveSymbol(export_id),
        ])
        .expect("remove alias_zero + export_sym");
    let r3 = assert_resolved_matches_oracle(&mut resolver, 0x1050, "after final removals");
    assert_eq!(r3.function_name, None);
    assert_eq!(r3.primary_symbol.as_deref(), Some("data_alias"));
}

#[test]
fn rename_and_config_changes_invalidate_and_preserve_integrity() {
    let snap = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.into(),
        binary(Some("x86:LE:64:default"), Some("gcc")),
        vec![block(0, ".text", 0x2000, 0x400, true)],
        vec![function(0, "sub_2000", 0x2000, 0x40, Some(0))],
        vec![symbol(0, "sym_old", 0x2000, SymbolKind::Function)],
        Vec::new(),
    )
    .canonicalize()
    .build()
    .expect("valid snapshot");

    let mut resolver =
        RevisionedAddressResolver::new(snap, InvalidationPolicy::IntervalAndNegativeAware);
    let res0 = assert_resolved_matches_oracle(&mut resolver, 0x2010, "before rename");
    let sym0 = assert_resolved_matches_oracle(&mut resolver, 0x2000, "before sym rename");
    assert_eq!(res0.function_name.as_deref(), Some("sub_2000"));
    assert_eq!(sym0.primary_symbol.as_deref(), Some("sym_old"));

    let fn_id = resolver.current_snapshot().functions()[0].id;
    let sym_id = resolver.current_snapshot().symbols()[0].id;
    resolver
        .apply_deltas([
            ProgramSnapshotDelta::RenameFunction {
                id: fn_id,
                name: "parse_header".into(),
            },
            ProgramSnapshotDelta::RenameSymbol {
                id: sym_id,
                name: "parse_header_sym".into(),
            },
        ])
        .expect("renames succeed");
    assert!(
        resolver.current_snapshot().integrity_report().is_valid(),
        "snapshot stays canonically ordered after renames"
    );

    let res1 = assert_resolved_matches_oracle(&mut resolver, 0x2010, "after func rename");
    let sym1 = assert_resolved_matches_oracle(&mut resolver, 0x2000, "after sym rename");
    assert_eq!(res1.function_name.as_deref(), Some("parse_header"));
    assert_eq!(sym1.primary_symbol.as_deref(), Some("parse_header_sym"));

    // Binary metadata / compiler spec change invalidates BinaryAndSpec dependents.
    resolver
        .apply_deltas([ProgramSnapshotDelta::ReplaceBinaryMetadata(binary(
            Some("x86:LE:64:default"),
            Some("clang"),
        ))])
        .expect("replace metadata");
    let res2 = assert_resolved_matches_oracle(&mut resolver, 0x2010, "after spec change");
    assert_eq!(res2.compiler_spec_id.as_deref(), Some("clang"));

    // External resource config digest bump invalidates cached derived resolutions.
    resolver.set_resource_config_digest(0xCAFE_BABE);
    let res3 = assert_resolved_matches_oracle(&mut resolver, 0x2010, "after resource config");
    assert_eq!(res3.resource_config_digest, 0xCAFE_BABE);
}

#[test]
fn range_and_predicate_negative_tokens_invalidate_only_on_overlap() {
    let mut resolver = RevisionedAddressResolver::new(
        empty_snapshot(),
        InvalidationPolicy::IntervalAndNegativeAware,
    );

    let view0 = resolver.pin_read_view();
    let (empty_blocks, range_tok) = view0.query_memory_blocks_overlapping(0x5000, 0x6000);
    assert!(empty_blocks.is_empty());
    assert_eq!(range_tok.observed, ObservedQueryOutcome::Empty);
    assert_eq!(
        range_tok.query,
        QueryShape::Range {
            table: SnapshotTable::MemoryBlocks,
            start: 0x5000,
            end: 0x6000,
        }
    );

    let (empty_preds, pred_tok) = view0.query_predicate_functions(
        PredicateScope::AddressRange {
            start: 0x5000,
            end: 0x6000,
        },
        |f| f.entry >= 0x5000 && f.entry < 0x6000,
    );
    assert!(empty_preds.is_empty());
    assert_eq!(pred_tok.observed, ObservedQueryOutcome::Empty);
    drop(view0);

    // Unrelated delta at 0x1000..0x2000 must NOT invalidate the 0x5000..0x6000 negative tokens.
    resolver
        .apply_deltas([
            ProgramSnapshotDelta::AddMemoryBlock(block(0, ".text_lo", 0x1000, 0x1000, true)),
            ProgramSnapshotDelta::AddFunction(function(0, "lo_fn", 0x1000, 0x40, None)),
        ])
        .expect("add disjoint block/func");

    let view1 = resolver.pin_read_view();
    let (blocks1, _) = view1.query_memory_blocks_overlapping(0x5000, 0x6000);
    assert!(blocks1.is_empty());
    drop(view1);

    // Overlapping insert inside 0x5000..0x6000 MUST invalidate both range_tok and pred_tok.
    let fp_overlap = fission_analysis_db::DeltaFootprint::from_deltas(
        resolver.current_snapshot(),
        &[
            ProgramSnapshotDelta::AddMemoryBlock(block(1, ".text_hi", 0x5800, 0x400, true)),
            ProgramSnapshotDelta::AddFunction(function(1, "hi_fn", 0x5800, 0x20, None)),
        ],
        resolver.current_stamp().generation,
        resolver.current_stamp().generation + 1,
    );
    assert!(range_tok.is_invalidated_by_footprint(&fp_overlap));
    assert!(pred_tok.is_invalidated_by_footprint(&fp_overlap));
}

#[test]
fn cancellation_abstains_and_rejected_delta_leaves_cache_and_generation_intact() {
    let snap = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.into(),
        binary(Some("x86:LE:64:default"), Some("gcc")),
        vec![block(0, ".text", 0x1000, 0x1000, true)],
        vec![function(0, "main", 0x1000, 0x50, Some(0))],
        Vec::new(),
        Vec::new(),
    )
    .canonicalize()
    .build()
    .expect("valid");

    let mut resolver =
        RevisionedAddressResolver::new(snap, InvalidationPolicy::IntervalAndNegativeAware);
    let baseline = assert_resolved_matches_oracle(&mut resolver, 0x1010, "baseline");
    let gen_before = resolver.current_stamp().generation;

    // Cancelled read must abstain and must not enter or overwrite the cache.
    let cancelled = resolver.resolve_address(0x1020, || true);
    assert_eq!(
        cancelled,
        DerivedResolutionOutcome::Abstained {
            reason: AbstainReason::Cancelled
        }
    );
    assert_eq!(resolver.cached_len(), 1);

    // Explicitly computing a cancelled view and trying to publish fails closed.
    let cancelled_comp = resolver
        .pin_read_view()
        .compute_address_resolution(0x1010, || true);
    assert!(!cancelled_comp.dependencies[0].is_complete());
    assert!(matches!(
        cancelled_comp.dependencies[0].completeness,
        QueryCompleteness::Incomplete { .. }
    ));
    assert_eq!(
        resolver.publish_derived(cancelled_comp.clone()),
        PublishDerivedOutcome::RejectedIncomplete {
            reason: AbstainReason::Cancelled
        }
    );
    assert_eq!(
        resolver.revalidate_and_publish(cancelled_comp),
        PublishDerivedOutcome::RejectedIncomplete {
            reason: AbstainReason::Cancelled
        }
    );

    // Rejected delta batch leaves generation and cache unchanged.
    let err = resolver
        .apply_deltas([ProgramSnapshotDelta::RemoveFunction(FunctionId(999))])
        .expect_err("unknown function id must fail");
    assert!(matches!(
        err,
        SnapshotUpdateError::RejectedDelta {
            index: 0,
            error: SnapshotDeltaError::UnknownTarget { .. }
        }
    ));
    assert_eq!(resolver.current_stamp().generation, gen_before);
    assert_eq!(resolver.metrics().deltas_rejected, 1);
    assert_eq!(
        assert_resolved_matches_oracle(&mut resolver, 0x1010, "after rejected delta"),
        baseline
    );
}

#[test]
fn pinned_reader_writer_interleaving_enforces_snapshot_isolation_and_revalidation() {
    let snap = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.into(),
        binary(Some("x86:LE:64:default"), Some("gcc")),
        vec![block(0, ".text", 0x1000, 0x4000, true)],
        vec![
            function(0, "fn_a", 0x1000, 0x40, Some(0)),
            function(1, "fn_b", 0x3000, 0x40, Some(0)),
        ],
        vec![symbol(0, "sym_a", 0x1000, SymbolKind::Function)],
        Vec::new(),
    )
    .canonicalize()
    .build()
    .expect("valid");

    let shared = Arc::new(RwLock::new(
        RevisionedAddressResolver::new(snap, InvalidationPolicy::IntervalAndNegativeAware)
            .with_max_retained_deltas(3),
    ));

    let view_gen0 = shared.read().unwrap().pin_read_view();
    assert_eq!(
        view_gen0.isolation_level(),
        IsolationLevel::SnapshotIsolation
    );
    assert_eq!(shared.read().unwrap().metrics().active_pinned_views, 1);

    let start_barrier = Arc::new(Barrier::new(2));
    let finish_barrier = Arc::new(Barrier::new(2));

    let reader_shared = Arc::clone(&shared);
    let r_start = Arc::clone(&start_barrier);
    let r_finish = Arc::clone(&finish_barrier);

    let reader_handle = thread::spawn(move || {
        let local_view = reader_shared.read().unwrap().pin_read_view();
        r_start.wait();
        r_finish.wait();
        // Old reader still observes fn_a and old fn_b on gen 0 (no torn read).
        let comp_a = local_view.compute_address_resolution(0x1010, || false);
        let comp_b = local_view.compute_address_resolution(0x3010, || false);
        let oracle_a = full_recompute_address_resolution(
            local_view.snapshot(),
            local_view.stamp().resource_config_digest,
            0x1010,
        );
        let oracle_b = full_recompute_address_resolution(
            local_view.snapshot(),
            local_view.stamp().resource_config_digest,
            0x3010,
        );
        assert_eq!(comp_a.outcome, DerivedResolutionOutcome::Resolved(oracle_a));
        assert_eq!(comp_b.outcome, DerivedResolutionOutcome::Resolved(oracle_b));
        (comp_a, comp_b)
    });

    start_barrier.wait();
    {
        // Writer mutates 0x1010 (renames fn_a) and leaves 0x3010 untouched.
        let mut writer = shared.write().unwrap();
        let fn_a_id = writer
            .current_snapshot()
            .functions()
            .iter()
            .find(|f| f.name == "fn_a")
            .unwrap()
            .id;
        writer
            .apply_deltas([ProgramSnapshotDelta::RenameFunction {
                id: fn_a_id,
                name: "fn_a_v2".into(),
            }])
            .expect("rename fn_a");
        writer
            .apply_deltas([ProgramSnapshotDelta::AddSymbol(symbol(
                0,
                "unrelated_sym",
                0x4500,
                SymbolKind::Data,
            ))])
            .expect("add unrelated symbol");
    }
    finish_barrier.wait();

    let (old_comp_a, old_comp_b) = reader_handle.join().expect("reader finishes cleanly");
    drop(view_gen0);
    assert_eq!(shared.read().unwrap().metrics().active_pinned_views, 0);

    let mut resolver = shared.write().unwrap();
    let current_gen = resolver.current_stamp().generation;
    assert_eq!(current_gen, 2);

    // Strict publish_derived rejects stale computations from gen 0.
    assert_eq!(
        resolver.publish_derived(old_comp_a.clone()),
        PublishDerivedOutcome::RejectedStaleGeneration {
            computed_at: 0,
            current: 2,
        }
    );
    assert_eq!(
        resolver.publish_derived(old_comp_b.clone()),
        PublishDerivedOutcome::RejectedStaleGeneration {
            computed_at: 0,
            current: 2,
        }
    );

    // Revalidation rejects 0x1010 (fn_a was renamed) but admits untouched 0x3010!
    assert_eq!(
        resolver.revalidate_and_publish(old_comp_a),
        PublishDerivedOutcome::RejectedInvalidated {
            computed_at: 0,
            current: 2,
        }
    );
    assert_eq!(
        resolver.revalidate_and_publish(old_comp_b.clone()),
        PublishDerivedOutcome::RevalidatedAndPublished {
            computed_at: 0,
            published_at: 2,
        }
    );
    assert_resolved_matches_oracle(&mut resolver, 0x1010, "after rejecting stale 0x1010");
    assert_resolved_matches_oracle(&mut resolver, 0x3010, "after revalidating 0x3010");

    // Once delta_log overflows `max_retained_deltas = 3`, a gen-0 view falls back
    // conservatively to per-table checks.
    resolver
        .apply_deltas([ProgramSnapshotDelta::AddSymbol(symbol(
            0,
            "s1",
            0x4600,
            SymbolKind::Data,
        ))])
        .expect("s1");
    resolver
        .apply_deltas([ProgramSnapshotDelta::AddSymbol(symbol(
            0,
            "s2",
            0x4700,
            SymbolKind::Data,
        ))])
        .expect("s2");
    assert_eq!(resolver.metrics().retained_delta_log_entries, 3);
    assert_eq!(
        resolver.revalidate_and_publish(old_comp_b),
        PublishDerivedOutcome::RejectedInvalidated {
            computed_at: 0,
            current: 4,
        }
    );
}

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

fn generate_deltas(
    snapshot: &ProgramSnapshot,
    rng: &mut Rng,
    step: usize,
) -> Vec<ProgramSnapshotDelta> {
    let addrs = [
        0x1000u64, 0x1010, 0x1040, 0x1080, 0x2000, 0x2020, 0x3000, 0x3050, 0x4000,
    ];
    let pick_addr = |rng: &mut Rng| addrs[rng.pick(addrs.len())];

    match rng.pick(10) {
        0 => {
            // Insert function in possibly empty range.
            let entry = pick_addr(rng);
            let size = match rng.pick(4) {
                0 => 0,
                1 => 0x10,
                2 => 0x40,
                _ => 0x100,
            };
            let mem_block = (!snapshot.memory_blocks().is_empty())
                .then(|| {
                    snapshot.memory_blocks()[rng.pick(snapshot.memory_blocks().len())]
                        .id
                        .0
                })
                .filter(|_| false); // keep None to allow independent range mutations without block overflow
            vec![ProgramSnapshotDelta::AddFunction(function(
                0,
                &format!("f_{step}"),
                entry,
                size,
                mem_block,
            ))]
        }
        1 if !snapshot.functions().is_empty() => {
            let idx = rng.pick(snapshot.functions().len());
            vec![ProgramSnapshotDelta::RemoveFunction(
                snapshot.functions()[idx].id,
            )]
        }
        2 if !snapshot.functions().is_empty() => {
            let idx = rng.pick(snapshot.functions().len());
            let entry = pick_addr(rng);
            let size = if rng.pick(3) == 0 { 0 } else { 0x30 };
            vec![ProgramSnapshotDelta::UpdateFunctionRange {
                id: snapshot.functions()[idx].id,
                entry,
                size,
            }]
        }
        3 if !snapshot.functions().is_empty() => {
            let idx = rng.pick(snapshot.functions().len());
            vec![ProgramSnapshotDelta::RenameFunction {
                id: snapshot.functions()[idx].id,
                name: format!("renamed_fn_{step}"),
            }]
        }
        4 => {
            let kind = match rng.pick(4) {
                0 => SymbolKind::Export,
                1 => SymbolKind::Function,
                2 => SymbolKind::Label,
                _ => SymbolKind::Data,
            };
            vec![ProgramSnapshotDelta::AddSymbol(symbol(
                0,
                &format!("sym_{step}"),
                pick_addr(rng),
                kind,
            ))]
        }
        5 if !snapshot.symbols().is_empty() => {
            let idx = rng.pick(snapshot.symbols().len());
            vec![ProgramSnapshotDelta::RenameSymbol {
                id: snapshot.symbols()[idx].id,
                name: format!("sym_r_{step}"),
            }]
        }
        6 if !snapshot.symbols().is_empty() => {
            let idx = rng.pick(snapshot.symbols().len());
            vec![ProgramSnapshotDelta::RemoveSymbol(
                snapshot.symbols()[idx].id,
            )]
        }
        7 => {
            let start = pick_addr(rng);
            vec![ProgramSnapshotDelta::AddMemoryBlock(block(
                0,
                &format!(".sec_{step}"),
                start,
                0x80,
                rng.pick(2) == 0,
            ))]
        }
        8 if !snapshot.memory_blocks().is_empty() => {
            let idx = rng.pick(snapshot.memory_blocks().len());
            vec![ProgramSnapshotDelta::UpdateMemoryBlockRange {
                id: snapshot.memory_blocks()[idx].id,
                start: pick_addr(rng),
                size: 0x60,
            }]
        }
        _ => {
            let spec = if rng.pick(2) == 0 { "gcc" } else { "clang" };
            vec![ProgramSnapshotDelta::ReplaceBinaryMetadata(binary(
                Some("x86:LE:64:default"),
                Some(spec),
            ))]
        }
    }
}

fn run_seeded_campaign(policy: InvalidationPolicy) -> (InvalidationMetrics, u64) {
    let probes: BTreeSet<u64> = [
        0x1000, 0x1010, 0x1020, 0x1040, 0x1080, 0x2000, 0x2020, 0x3000, 0x3050, 0x4000, 0x9999,
    ]
    .into_iter()
    .collect();

    let mut aggregate = InvalidationMetrics::default();
    let mut missed_invalidations = 0u64;

    for seed in 1u64..=8 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut resolver =
            RevisionedAddressResolver::new(empty_snapshot(), policy).with_max_retained_deltas(32);

        for &addr in &probes {
            let _ = assert_resolved_matches_oracle(&mut resolver, addr, "seed warm-up");
        }

        let mut stale_views = Vec::new();
        for step in 0..80 {
            if step % 20 == 7 {
                stale_views.push(
                    resolver
                        .pin_read_view()
                        .compute_address_resolution(0x1010, || false),
                );
            }
            if step % 17 == 0 {
                resolver.set_resource_config_digest(rng.next_u64());
            } else {
                let deltas = generate_deltas(resolver.current_snapshot(), &mut rng, step);
                let _ = resolver.apply_deltas(deltas);
            }

            // Cancelled reads must abstain without corrupting cache.
            if step % 15 == 0 {
                assert_eq!(
                    resolver.resolve_address(0x1000, || true),
                    DerivedResolutionOutcome::Abstained {
                        reason: AbstainReason::Cancelled
                    }
                );
            }

            // Revalidate older computation; if admitted, it must still agree with current oracle.
            if let Some(old_comp) = stale_views.pop() {
                match resolver.revalidate_and_publish(old_comp.clone()) {
                    PublishDerivedOutcome::Published { .. }
                    | PublishDerivedOutcome::RevalidatedAndPublished { .. } => {
                        let expected = full_recompute_address_resolution(
                            resolver.current_snapshot(),
                            resolver.current_stamp().resource_config_digest,
                            old_comp.address,
                        );
                        if let DerivedResolutionOutcome::Resolved(actual) = old_comp.outcome
                            && actual != expected
                        {
                            missed_invalidations += 1;
                        }
                    }
                    _ => {}
                }
            }

            // Query every probe and verify cache + recomputation match full oracle.
            for &addr in &probes {
                let expected = full_recompute_address_resolution(
                    resolver.current_snapshot(),
                    resolver.current_stamp().resource_config_digest,
                    addr,
                );
                let actual = resolver.resolve_address(addr, || false);
                if actual != DerivedResolutionOutcome::Resolved(expected) {
                    missed_invalidations += 1;
                }
            }

            assert!(
                resolver.metrics().retained_delta_log_entries
                    <= resolver.metrics().max_retained_deltas
            );
        }

        let m = resolver.metrics();
        assert_eq!(m.active_pinned_views, 0);
        aggregate.queries_total += m.queries_total;
        aggregate.cache_hits += m.cache_hits;
        aggregate.recomputations += m.recomputations;
        aggregate.deltas_committed += m.deltas_committed;
        aggregate.invalidation_fanout_total += m.invalidation_fanout_total;
        aggregate.max_invalidation_fanout_per_delta = aggregate
            .max_invalidation_fanout_per_delta
            .max(m.max_invalidation_fanout_per_delta);
        aggregate.false_invalidations += m.false_invalidations;
        aggregate.revalidation_successes += m.revalidation_successes;
        aggregate.revalidation_failures += m.revalidation_failures;
        aggregate.estimated_retained_bytes += m.estimated_retained_bytes;
        aggregate.retained_delta_log_entries = m.retained_delta_log_entries;
        aggregate.max_retained_deltas = m.max_retained_deltas;
    }

    (aggregate, missed_invalidations)
}

#[test]
fn seeded_differential_edit_sequences_agree_with_full_recomputation_and_compare_policies() {
    let (conservative, conservative_missed) =
        run_seeded_campaign(InvalidationPolicy::ConservativeTableGeneration);
    let (precise, precise_missed) =
        run_seeded_campaign(InvalidationPolicy::IntervalAndNegativeAware);

    assert_eq!(conservative_missed, 0);
    assert_eq!(precise_missed, 0);
    assert!(
        precise.invalidation_fanout_total < conservative.invalidation_fanout_total,
        "expected interval+negative policy fanout ({}) < conservative ({})",
        precise.invalidation_fanout_total,
        conservative.invalidation_fanout_total
    );
    assert!(
        precise.false_invalidations < conservative.false_invalidations,
        "expected interval+negative false invalidations ({}) < conservative ({})",
        precise.false_invalidations,
        conservative.false_invalidations
    );
    assert!(
        precise.recomputations < conservative.recomputations,
        "expected interval+negative recomputations ({}) < conservative ({})",
        precise.recomputations,
        conservative.recomputations
    );

    eprintln!(
        "[#1284 metrics] conservative: queries={}, hits={}, recomputations={}, ratio={:.3}, fanout={}, max_fanout={}, false_inval={}, missed={}",
        conservative.queries_total,
        conservative.cache_hits,
        conservative.recomputations,
        conservative.recomputation_cost_ratio(),
        conservative.invalidation_fanout_total,
        conservative.max_invalidation_fanout_per_delta,
        conservative.false_invalidations,
        conservative_missed,
    );
    eprintln!(
        "[#1284 metrics] interval_negative: queries={}, hits={}, recomputations={}, ratio={:.3}, fanout={}, max_fanout={}, false_inval={}, reval_ok={}, reval_fail={}, retained_entries={}, retained_bytes={}, missed={}",
        precise.queries_total,
        precise.cache_hits,
        precise.recomputations,
        precise.recomputation_cost_ratio(),
        precise.invalidation_fanout_total,
        precise.max_invalidation_fanout_per_delta,
        precise.false_invalidations,
        precise.revalidation_successes,
        precise.revalidation_failures,
        precise.retained_delta_log_entries,
        precise.estimated_retained_bytes,
        precise_missed,
    );
}

#[test]
fn whole_function_predicate_token_is_invalidated_by_add_function() {
    for policy in [
        InvalidationPolicy::ConservativeTableGeneration,
        InvalidationPolicy::IntervalAndNegativeAware,
    ] {
        for scope in [PredicateScope::BinaryAndSpec, PredicateScope::WholeTable] {
            let snap = ProgramSnapshotBuilder::from_raw_parts(
                PROGRAM_SNAPSHOT_SCHEMA.into(),
                binary(Some("x86:LE:64:default"), Some("gcc")),
                vec![block(0, ".text", 0x1000, 0x1000, true)],
                vec![function(0, "main", 0x1000, 0x50, Some(0))],
                Vec::new(),
                Vec::new(),
            )
            .canonicalize()
            .build()
            .expect("snapshot");
            let mut resolver = RevisionedAddressResolver::new(snap, policy);
            let view = resolver.pin_read_view();
            let (rows, tok) = view.query_predicate_functions(scope.clone(), |_| true);
            assert_eq!(rows.len(), 1);
            drop(view);

            let add = [ProgramSnapshotDelta::AddFunction(function(
                1, "extra", 0x1800, 0x20, None,
            ))];
            let fp = fission_analysis_db::DeltaFootprint::from_deltas(
                resolver.current_snapshot(),
                &add,
                resolver.current_stamp().generation,
                resolver.current_stamp().generation + 1,
            );
            assert!(
                tok.is_invalidated_by_footprint(&fp),
                "{policy:?}/{scope:?}: footprint must invalidate"
            );

            resolver.apply_deltas(add).expect("add");
            assert!(
                tok.is_invalidated_by_table_generations(resolver.current_stamp()),
                "{policy:?}/{scope:?}: generation check must invalidate"
            );
            let view = resolver.pin_read_view();
            let (rows2, _) = view.query_predicate_functions(scope.clone(), |_| true);
            assert_eq!(rows2.len(), 2);
        }
    }
}

#[test]
fn address_range_predicate_only_reads_rows_in_range() {
    let snap = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.into(),
        binary(Some("x86:LE:64:default"), Some("gcc")),
        vec![block(0, ".text", 0x1000, 0x1000, true)],
        vec![function(0, "main", 0x1000, 0x50, Some(0))],
        Vec::new(),
        Vec::new(),
    )
    .canonicalize()
    .build()
    .expect("snapshot");
    let resolver =
        RevisionedAddressResolver::new(snap, InvalidationPolicy::IntervalAndNegativeAware);
    let view = resolver.pin_read_view();
    // Predicate accepts everything; the recorded range must still bound the read.
    let (rows, tok) = view.query_predicate_functions(
        PredicateScope::AddressRange {
            start: 0x5000,
            end: 0x6000,
        },
        |_| true,
    );
    assert!(rows.is_empty(), "main at 0x1000 is outside the range");
    assert_eq!(tok.observed, ObservedQueryOutcome::Empty);

    // A function added inside the range must invalidate the token.
    let fp = fission_analysis_db::DeltaFootprint::from_deltas(
        resolver.current_snapshot(),
        &[ProgramSnapshotDelta::AddFunction(function(
            1, "hi", 0x5800, 0x20, None,
        ))],
        resolver.current_stamp().generation,
        resolver.current_stamp().generation + 1,
    );
    assert!(tok.is_invalidated_by_footprint(&fp));

    // And a row inside the range is returned.
    let (rows_in, _) = view.query_predicate_functions(
        PredicateScope::AddressRange {
            start: 0x1000,
            end: 0x2000,
        },
        |_| true,
    );
    assert_eq!(rows_in.len(), 1);
}
