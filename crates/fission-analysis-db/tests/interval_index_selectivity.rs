//! Correctness, selectivity, foreign-key integrity, and release-mode
//! performance comparisons for [`fission_analysis_db::ProgramSnapshot`] range
//! and point interval queries (#1283).

use fission_analysis_db::{
    BinaryMetadata, FactConfidence, FactSource, FunctionId, FunctionKind, FunctionRecord,
    IntervalQueryStats, MemoryBlock, MemoryBlockId, Permissions, ProgramSnapshot,
    ProgramSnapshotBuilder, Provenance, SnapshotIntegrityIssue, SnapshotTable,
};
use std::hint::black_box;
use std::time::Instant;

fn synthetic_binary_meta() -> BinaryMetadata {
    BinaryMetadata {
        content_hash: "0123456789abcdef".to_string(),
        format: "ELF".to_string(),
        bitness: 64,
        image_base: 0x1000,
        entry_point: 0x1000,
        processor: Some("x86".to_string()),
        endian: Some("little".to_string()),
        abi: Some("SystemV".to_string()),
        language_id: Some("x86:LE:64:default".to_string()),
        compiler_spec_id: Some("gcc".to_string()),
        packing: None,
    }
}

fn synthetic_provenance() -> Provenance {
    Provenance {
        source: FactSource::Loader,
        confidence: FactConfidence::Proven,
        detail: Some("synthetic-test".to_string()),
    }
}

fn make_block(name: &str, start: u64, size: u64) -> MemoryBlock {
    MemoryBlock {
        id: MemoryBlockId(0),
        name: name.to_string(),
        start,
        size,
        virtual_size: size,
        file_offset: 0,
        file_size: size,
        permissions: Permissions {
            read: true,
            write: false,
            execute: true,
        },
        provenance: synthetic_provenance(),
    }
}

fn make_function(
    name: &str,
    entry: u64,
    size: u64,
    memory_block: Option<MemoryBlockId>,
) -> FunctionRecord {
    FunctionRecord {
        id: FunctionId(0),
        name: name.to_string(),
        entry,
        size,
        kind: FunctionKind::Code,
        is_import: false,
        is_export: false,
        is_thunk: false,
        thunk_target: None,
        memory_block,
        external_library: None,
        provenance: synthetic_provenance(),
    }
}

fn brute_force_overlapping_ids(snapshot: &ProgramSnapshot, start: u64, end: u64) -> Vec<u32> {
    snapshot
        .memory_blocks()
        .iter()
        .filter(|block| {
            start < end
                && block.start < end
                && block
                    .start
                    .checked_add(block.size)
                    .is_some_and(|block_end| start < block_end)
        })
        .map(|block| block.id.0)
        .collect()
}

fn brute_force_best_function_id(snapshot: &ProgramSnapshot, addr: u64) -> Option<u32> {
    let best_sized = snapshot
        .functions()
        .iter()
        .filter(|f| {
            f.size > 0
                && f.entry <= addr
                && f.entry.checked_add(f.size).is_some_and(|end| addr < end)
        })
        .min_by_key(|f| (f.size, f.entry, f.id));
    if let Some(f) = best_sized {
        return Some(f.id.0);
    }
    snapshot.function_at(addr).map(|f| f.id.0)
}

fn brute_force_best_block_id(snapshot: &ProgramSnapshot, addr: u64) -> Option<u32> {
    snapshot
        .memory_blocks()
        .iter()
        .filter(|b| {
            b.size > 0
                && b.start <= addr
                && b.start.checked_add(b.size).is_some_and(|end| addr < end)
        })
        .min_by_key(|b| (b.start, b.id))
        .map(|b| b.id.0)
}

fn assert_snapshot_matches_brute_force(
    snapshot: &ProgramSnapshot,
    probes: &[u64],
    windows: &[(u64, u64)],
) {
    for &addr in probes {
        assert_eq!(
            snapshot.function_containing(addr).map(|f| f.id.0),
            brute_force_best_function_id(snapshot, addr),
            "function_containing mismatch at 0x{addr:x}"
        );
        assert_eq!(
            snapshot.memory_block_containing(addr).map(|b| b.id.0),
            brute_force_best_block_id(snapshot, addr),
            "memory_block_containing mismatch at 0x{addr:x}"
        );
    }
    for &(start, end) in windows {
        let got: Vec<u32> = snapshot
            .memory_blocks_overlapping(start, end)
            .map(|b| b.id.0)
            .collect();
        let expected = brute_force_overlapping_ids(snapshot, start, end);
        assert_eq!(
            got, expected,
            "memory_blocks_overlapping mismatch on [0x{start:x}, 0x{end:x})"
        );
    }
}

#[test]
fn small_and_large_disjoint_nested_duplicate_and_boundary_snapshots_match_brute_force() {
    // 1. Small table (<= 32 intervals, exercises linear fast path) with zero-sized,
    //    duplicate, and u64::MAX boundary ranges.
    let mut small = ProgramSnapshotBuilder::new(synthetic_binary_meta());
    let b_enclosing = small
        .add_memory_block(make_block("enclosing", 0x1000, 0x10_0000))
        .unwrap();
    let b_dup_a = small
        .add_memory_block(make_block("dup_a", 0x2000, 0x100))
        .unwrap();
    let _ = small
        .add_memory_block(make_block("dup_b", 0x2000, 0x200))
        .unwrap();
    let _ = small
        .add_memory_block(make_block("zero_size", 0x3000, 0))
        .unwrap();
    let _ = small
        .add_memory_block(make_block("top_edge", u64::MAX - 8, 8))
        .unwrap();
    let _ = small
        .add_memory_block(make_block("top_zero", u64::MAX, 0))
        .unwrap();
    small
        .add_function(make_function("zero_label", 0x2000, 0, Some(b_dup_a)))
        .unwrap();
    small
        .add_function(make_function("outer", 0x1000, 0x8000, Some(b_enclosing)))
        .unwrap();
    small
        .add_function(make_function("inner", 0x2000, 0x40, Some(b_dup_a)))
        .unwrap();
    let small_snap = small.canonicalize().build().expect("valid small snapshot");

    assert_snapshot_matches_brute_force(
        &small_snap,
        &[
            0,
            0x0fff,
            0x1000,
            0x2000,
            0x203f,
            0x2040,
            0x3000,
            u64::MAX - 9,
            u64::MAX - 8,
            u64::MAX - 1,
            u64::MAX,
        ],
        &[
            (0x1000, 0x1000),
            (0x3000, 0x2000),
            (0x1fff, 0x2001),
            (0x2ff0, 0x3010),
            (u64::MAX - 16, u64::MAX),
        ],
    );

    // 2. Large pathological snapshot (> 4096 short blocks enclosed in one long block)
    //    plus duplicate intervals near the tail.
    let mut large = ProgramSnapshotBuilder::new(synthetic_binary_meta());
    let long_id = large
        .add_memory_block(make_block("long_arena", 0x1000, 0x2000_0000))
        .unwrap();
    for i in 0u64..4096 {
        let start = 0x2000 + i * 0x100;
        let blk = large
            .add_memory_block(make_block(&format!("blk_{i}"), start, 0x40))
            .unwrap();
        large
            .add_function(make_function(&format!("fn_{i}"), start, 0x20, Some(blk)))
            .unwrap();
    }
    // Duplicate intervals at identical address.
    large
        .add_memory_block(make_block("dup_tail_1", 0x0FFF_0000, 0x40))
        .unwrap();
    large
        .add_memory_block(make_block("dup_tail_2", 0x0FFF_0000, 0x80))
        .unwrap();
    large
        .add_function(make_function("long_fn", 0x1000, 0x2000_0000, Some(long_id)))
        .unwrap();
    let large_snap = large.canonicalize().build().expect("valid large snapshot");

    let mut probes = vec![0x0fff, 0x1000, 0x1800, 0x2000, 0x2010, 0x203f, 0x2050];
    probes.extend([
        0x0FFF_0000,
        0x0FFF_0050,
        0x1FFF_FFFF,
        0x2000_1000,
        0x3000_0000,
    ]);
    let windows = [
        (0x0, 0x1000),
        (0x1000, 0x1001),
        (0x2000, 0x2150),
        (0x0FFF_0000, 0x0FFF_0020),
        (0x1F00_0000, 0x2100_1000),
    ];
    assert_snapshot_matches_brute_force(&large_snap, &probes, &windows);
}

#[test]
fn long_enclosing_interval_does_not_degrade_selectivity_to_linear_scan() {
    let mut builder = ProgramSnapshotBuilder::new(synthetic_binary_meta());
    let long_blk = builder
        .add_memory_block(make_block("enclosing", 0x1000, 0x4000_0000))
        .unwrap();
    builder
        .add_function(make_function(
            "enclosing_fn",
            0x1000,
            0x4000_0000,
            Some(long_blk),
        ))
        .unwrap();
    for i in 0u64..4096 {
        let start = 0x1_0000 + i * 0x100;
        let blk = builder
            .add_memory_block(make_block(&format!("b_{i}"), start, 0x40))
            .unwrap();
        builder
            .add_function(make_function(&format!("f_{i}"), start, 0x40, Some(blk)))
            .unwrap();
    }
    let snap = builder.canonicalize().build().expect("valid");

    // Under the old prefix_max_end backward walk, querying any address near the
    // right edge scanned all 4,097 entries because `enclosing` kept prefix_max_end
    // above the probe for the entire table. The augmented binary interval tree
    // must prune every disjoint subtree and visit O(log N + k) nodes.
    let tail_addr = 0x1_0000 + 4095 * 0x100 + 0x10;
    let blk_point_stats = snap.memory_block_point_query_stats(tail_addr);
    let fn_point_stats = snap.function_point_query_stats(tail_addr);
    let blk_overlap_stats = snap.memory_block_overlap_query_stats(tail_addr, tail_addr + 0x20);

    assert_eq!(blk_point_stats.matched_intervals, 2);
    assert_eq!(fn_point_stats.matched_intervals, 2);
    assert_eq!(blk_overlap_stats.matched_intervals, 2);
    assert!(
        blk_point_stats.nodes_visited <= 128,
        "expected O(log N + k) visited nodes for block point query, got {:?}",
        blk_point_stats
    );
    assert!(
        fn_point_stats.nodes_visited <= 128,
        "expected O(log N + k) visited nodes for function point query, got {:?}",
        fn_point_stats
    );
    assert!(
        blk_overlap_stats.nodes_visited <= 128,
        "expected O(log N + k) visited nodes for block overlap query, got {:?}",
        blk_overlap_stats
    );

    // An interval past the right edge of every short block (covered only by `enclosing`)
    // prunes the entire left half / subtrees whose max_end <= 0x2000_0000.
    let high_stats = snap.memory_block_point_query_stats(0x3000_0000);
    assert_eq!(high_stats.matched_intervals, 1);
    assert!(
        high_stats.nodes_visited <= 32,
        "expected O(log N) visited nodes when only long_blk matches, got {:?}",
        high_stats
    );
}

#[test]
fn dense_foreign_key_validation_reports_dangling_and_validates_clean_snapshots() {
    let mut builder = ProgramSnapshotBuilder::new(synthetic_binary_meta());
    let b0 = builder
        .add_memory_block(make_block("text", 0x1000, 0x1000))
        .unwrap();
    let b1 = builder
        .add_memory_block(make_block("data", 0x3000, 0x1000))
        .unwrap();
    builder
        .add_function(make_function("f0", 0x1000, 0x20, Some(b0)))
        .unwrap();
    builder
        .add_function(make_function("f1", 0x3000, 0x20, Some(b1)))
        .unwrap();
    let snap = builder.canonicalize().build().expect("valid");
    assert!(snap.integrity_report().is_valid());

    // Staging rejects a dangling/removed block ID via Delta/Build checks.
    let mut broken = ProgramSnapshotBuilder::new(synthetic_binary_meta());
    let err = broken
        .add_function(make_function("bad", 0x1000, 0x10, Some(MemoryBlockId(42))))
        .expect_err("dangling staging ref must fail");
    assert!(
        matches!(
            err,
            fission_analysis_db::SnapshotDeltaError::DanglingReference {
                table: SnapshotTable::Functions,
                target_table: SnapshotTable::MemoryBlocks,
                target_id: 42,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
    let _ = IntervalQueryStats::default();
    let _ = SnapshotIntegrityIssue::DerivedIndexMismatch {
        table: SnapshotTable::Functions,
    };
}

/// Baseline reference model matching the pre-#1283 `prefix_max_end` backward walk.
struct LegacyPrefixMaxIndex {
    intervals: Vec<(u64, u64, usize)>,
    prefix_max_end: Vec<u64>,
}

impl LegacyPrefixMaxIndex {
    fn from_blocks(blocks: &[MemoryBlock]) -> Self {
        let mut intervals: Vec<(u64, u64, usize)> = blocks
            .iter()
            .enumerate()
            .filter_map(|(idx, b)| {
                let end = b.start.checked_add(b.size)?;
                (b.start < end).then_some((b.start, end, idx))
            })
            .collect();
        intervals.sort_unstable();
        let mut prefix_max_end = Vec::with_capacity(intervals.len());
        let mut max_end = 0;
        for &(_, end, _) in &intervals {
            max_end = max_end.max(end);
            prefix_max_end.push(max_end);
        }
        Self {
            intervals,
            prefix_max_end,
        }
    }

    fn count_containing_visited(&self, address: u64) -> (usize, usize) {
        let mut cursor = self
            .intervals
            .partition_point(|&(start, _, _)| start <= address);
        let mut count = 0usize;
        let mut visited = 0usize;
        while cursor > 0 {
            if self.prefix_max_end[cursor - 1] <= address {
                break;
            }
            cursor -= 1;
            visited += 1;
            if address < self.intervals[cursor].1 {
                count += 1;
            }
        }
        (count, visited)
    }
}

#[test]
#[ignore = "comparative latency measurement; run with cargo test --release -p fission-analysis-db --test interval_index_selectivity -- --ignored --nocapture"]
fn benchmark_legacy_vs_interval_tree_selectivity() {
    let n = 10_000u64;
    let mut builder = ProgramSnapshotBuilder::new(synthetic_binary_meta());
    builder
        .add_memory_block(make_block("enclosing", 0x1000, 0x4000_0000))
        .unwrap();
    for i in 0..n {
        let start = 0x1_0000 + i * 0x100;
        builder
            .add_memory_block(make_block(&format!("b_{i}"), start, 0x40))
            .unwrap();
    }
    let snap = builder.canonicalize().build().expect("valid");
    let legacy = LegacyPrefixMaxIndex::from_blocks(snap.memory_blocks());

    let queries: Vec<u64> = (0..1000)
        .map(|k| 0x1_0000 + (n - 1000 + k) * 0x100 + 0x10)
        .collect();

    let mut legacy_visited = 0usize;
    let t_legacy_point = Instant::now();
    let mut legacy_hits = 0usize;
    for &q in &queries {
        let (c, v) = legacy.count_containing_visited(black_box(q));
        legacy_hits += c;
        legacy_visited += v;
    }
    let legacy_point_dur = t_legacy_point.elapsed();

    let t_tree_point = Instant::now();
    let mut tree_hits = 0usize;
    for &q in &queries {
        if let Some(b) = snap.memory_block_containing(black_box(q)) {
            tree_hits += b.id.0 as usize;
        }
    }
    let tree_point_dur = t_tree_point.elapsed();

    let sample_stats = snap.memory_block_point_query_stats(queries[500]);

    let t_legacy_overlap = Instant::now();
    let mut legacy_overlap_hits = 0usize;
    for &q in &queries {
        legacy_overlap_hits +=
            brute_force_overlapping_ids(&snap, black_box(q), black_box(q + 0x20)).len();
    }
    let legacy_overlap_dur = t_legacy_overlap.elapsed();

    let t_tree_overlap = Instant::now();
    let mut tree_overlap_hits = 0usize;
    for &q in &queries {
        tree_overlap_hits += snap
            .memory_blocks_overlapping(black_box(q), black_box(q + 0x20))
            .count();
    }
    let tree_overlap_dur = t_tree_overlap.elapsed();
    let sample_overlap_stats =
        snap.memory_block_overlap_query_stats(queries[500], queries[500] + 0x20);

    eprintln!(
        "N={} nested+long (1000 tail queries):\n  point: legacy_prefix_max={:?} (avg_visited={}) vs interval_tree={:?} (nodes_visited={}, matches={})\n  overlap: linear_scan={:?} vs interval_tree={:?} (nodes_visited={}, matches={})\n  checksums=({}, {}, {}, {})",
        snap.memory_blocks().len(),
        legacy_point_dur,
        legacy_visited / queries.len(),
        tree_point_dur,
        sample_stats.nodes_visited,
        sample_stats.matched_intervals,
        legacy_overlap_dur,
        tree_overlap_dur,
        sample_overlap_stats.nodes_visited,
        sample_overlap_stats.matched_intervals,
        legacy_hits,
        tree_hits,
        legacy_overlap_hits,
        tree_overlap_hits,
    );
    assert_eq!(legacy_overlap_hits, tree_overlap_hits);
}
