//! Microbenchmarks for `fission-pcode` synthetic P-code validation,
//! optimizer passes, def-use construction, conditional-constant propagation,
//! CFG derivation, and DOT graph export.
//!
//! All fixtures are built in-code; no lifters or `.sla` resources are used.
//!
//! Run with: `cargo bench --profile quick-release -p fission-pcode --bench throughput`

use fission_pcode::cfg::AddressCfgSnapshot;
use fission_pcode::graph::PcodeGraph;
use fission_pcode::optimizer::passes::cond_const::{
    ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
};
use fission_pcode::optimizer::passes::def_use::DefUseTracker;
use fission_pcode::optimizer::{
    CommonSubexpressionEliminator, CopyPropagator, DeadCodeEliminator, OptimizationRules,
    SubvariableFlowOptimizer,
};
use fission_pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map, structuring_cfg_edges,
};
use fission_pcode_ir::space::{REGISTER_SPACE_ID, UNIQUE_SPACE_ID};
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
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn const_vn(val: i64, size: u32) -> Varnode {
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

/// A straight-line 8-block diamond/join function with 12 ops per block:
/// copies, adds, subpieces, and constant folds that exercise several optimizer
/// rules and def-use consumers.
fn synthetic_function(blocks: u32, ops_per_block: u32) -> PcodeFunction {
    let mut result = Vec::with_capacity(blocks as usize);
    for b in 0..blocks {
        let start = 0x401000u64 + u64::from(b) * 0x100;
        let mut ops = Vec::with_capacity(ops_per_block as usize + 2);
        let mut seq = 0u32;
        for i in 0..ops_per_block {
            let addr = start + u64::from(i) * 4;
            let tmp = 0x1000 + u64::from(i) * 8;
            match i % 6 {
                0 => ops.push(op(
                    seq,
                    PcodeOpcode::Copy,
                    addr,
                    Some(uniq(tmp, 4)),
                    vec![reg(0x38, 4)],
                )),
                1 => ops.push(op(
                    seq,
                    PcodeOpcode::IntAdd,
                    addr,
                    Some(uniq(tmp + 4, 4)),
                    vec![uniq(tmp, 4), const_vn(7, 4)],
                )),
                2 => ops.push(op(
                    seq,
                    PcodeOpcode::IntAdd,
                    addr,
                    Some(uniq(tmp + 4, 4)),
                    vec![reg(0x38, 4), const_vn(9, 4)],
                )),
                3 => ops.push(op(
                    seq,
                    PcodeOpcode::Copy,
                    addr,
                    Some(reg(0x00, 4)),
                    vec![uniq(tmp + 4, 4)],
                )),
                4 => ops.push(op(
                    seq,
                    PcodeOpcode::SubPiece,
                    addr,
                    Some(uniq(tmp, 2)),
                    vec![reg(0x00, 4), const_vn(0, 4)],
                )),
                _ => ops.push(op(
                    seq,
                    PcodeOpcode::IntXor,
                    addr,
                    Some(uniq(tmp + 4, 4)),
                    vec![uniq(tmp + 4, 4), const_vn(0, 4)],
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
                vec![const_vn((0x401000 + u64::from(b + 1) * 0x100) as i64, 8)],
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

/// A small branchy function whose compare folds to a constant so conditional
/// constant propagation proves one branch taken and one unreachable.
fn synthetic_cond_function() -> PcodeFunction {
    let b0_ops = vec![
        op(
            0,
            PcodeOpcode::IntEqual,
            0x1000,
            Some(uniq(0x10, 1)),
            vec![const_vn(5, 4), const_vn(5, 4)],
        ),
        op(
            1,
            PcodeOpcode::CBranch,
            0x1000,
            None,
            vec![const_vn(0x1010, 8), uniq(0x10, 1)],
        ),
    ];
    let b1_ops = vec![
        op(
            0,
            PcodeOpcode::Copy,
            0x1010,
            Some(uniq(0x20, 4)),
            vec![const_vn(1, 4)],
        ),
        op(
            1,
            PcodeOpcode::Branch,
            0x1010,
            None,
            vec![const_vn(0x1030, 8)],
        ),
    ];
    let b2_ops = vec![
        op(
            0,
            PcodeOpcode::Copy,
            0x1020,
            Some(uniq(0x20, 4)),
            vec![const_vn(2, 4)],
        ),
        op(
            1,
            PcodeOpcode::Branch,
            0x1020,
            None,
            vec![const_vn(0x1030, 8)],
        ),
    ];
    let b3_ops = vec![op(0, PcodeOpcode::Return, 0x1030, None, vec![reg(0x00, 4)])];
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: b0_ops,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![3],
                ops: b1_ops,
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![3],
                ops: b2_ops,
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                successors: vec![],
                ops: b3_ops,
            },
        ],
    }
}

fn main() {
    let medium = synthetic_function(8, 12);
    let large = synthetic_function(16, 12);
    medium.validate().expect("synthetic function validates");

    measure("pcode_validate_medium", 50_000, || {
        black_box(medium.validate().unwrap());
    });

    let rules = OptimizationRules::new();
    let medium_ops: Vec<PcodeOp> = medium
        .blocks
        .iter()
        .flat_map(|block| block.ops.iter().cloned())
        .collect();
    measure("optimizer_rules_try_optimize", 20_000, || {
        let mut changed = 0usize;
        for op in &medium_ops {
            if rules.try_optimize(black_box(op)).is_some() {
                changed += 1;
            }
        }
        black_box(changed);
    });

    let mut tracker = DefUseTracker::new();
    measure("def_use_build_medium", 20_000, || {
        tracker.build(black_box(&medium));
        black_box(tracker.def_count(&reg(0x00, 4)));
    });

    tracker.build(&medium);
    measure("optimizer_copy_propagation", 10_000, || {
        let mut func = black_box(medium.clone());
        let changed = CopyPropagator::new().eliminate(&mut func, &tracker);
        black_box(changed);
    });
    let mut cse = CommonSubexpressionEliminator::new();
    measure("optimizer_cse", 10_000, || {
        let mut func = black_box(medium.clone());
        let changed = cse.eliminate(&mut func);
        black_box(changed);
    });
    let dead_code = DeadCodeEliminator::new();
    measure("optimizer_dead_code", 10_000, || {
        let mut func = black_box(medium.clone());
        let mut modified = false;
        dead_code.eliminate(&mut func, &mut modified);
        black_box(modified);
    });
    let mut subvar = SubvariableFlowOptimizer::new();
    measure("optimizer_subvariable_flow", 10_000, || {
        let mut func = black_box(medium.clone());
        let changed = subvar.eliminate(&mut func, &tracker);
        black_box(changed);
    });

    let cond_func = synthetic_cond_function();
    let analysis = ConditionalConstantAnalysis::new(ConditionalConstConfig {
        byte_order: ByteOrder::Little,
        max_block_visits: 20_000,
        callee_saved_ranges: Vec::new(),
    });
    let facts = analysis.analyze(&cond_func);
    assert_eq!(facts.proven_branch_count(), 1);
    measure("cond_const_analyze_4blocks", 20_000, || {
        let facts = analysis.analyze(black_box(&cond_func));
        black_box((facts.proven_branch_count(), facts.proven_unreachable(2)));
    });
    let seeded_ops = synthetic_cond_function().blocks[0].ops[..1].to_vec();
    measure("cond_const_value_after_ops", 100_000, || {
        let value = analysis.value_after_ops(
            black_box(&cond_func),
            black_box(&seeded_ops),
            &[(reg(0x38, 4), 5)],
            &uniq(0x10, 1),
        );
        black_box(value);
    });

    measure("cfg_cfg_builder_medium", 50_000, || {
        let snapshot = AddressCfgSnapshot::from_pcode_cfg_builder(black_box(&medium)).unwrap();
        black_box(snapshot.edges.len());
    });
    measure("cfg_structuring_medium", 50_000, || {
        let snapshot = AddressCfgSnapshot::from_pcode_structuring(black_box(&medium));
        black_box(snapshot.edges.len());
    });

    measure("block_cfg_successor_flatten", 20_000, || {
        let addr = build_address_to_index_map(black_box(&large));
        let layout = build_layout_fallthrough_map(&large);
        let succ = build_successor_index_map(&large, &addr, &layout);
        let pred = build_predecessor_index_map(&succ);
        let edges = structuring_cfg_edges(&large);
        black_box((succ.len(), pred.len(), edges.len()));
    });

    let dot_fixture = medium.clone();
    measure("pcode_graph_to_dot_medium", 5_000, || {
        let dot = PcodeGraph::to_dot(black_box(&dot_fixture), None);
        black_box(dot.len());
    });

    measure("nir_admission_facts_from_pcode", 200_000, || {
        let facts = fission_pcode::midend::nir_admission_facts_from_pcode(black_box(&medium));
        black_box((facts.block_count, facts.op_count));
    });

    for blocks in [4u32, 16, 64] {
        let scaled = synthetic_function(blocks, 12);
        let iters = match blocks {
            4 => 20_000,
            16 => 6_000,
            _ => 1_500,
        };
        let name = format!("scaling_validate_nblocks{blocks}");
        measure(&name, iters, || {
            black_box(scaled.validate().unwrap());
        });
    }

    for ops_per_block in [8u32, 32, 64] {
        let scaled = synthetic_function(4, ops_per_block);
        let iters = match ops_per_block {
            8 => 5_000,
            32 => 1_200,
            _ => 500,
        };
        let name = format!("scaling_def_use_nops{}", 4 * ops_per_block);
        measure(&name, iters, || {
            let mut local = DefUseTracker::new();
            local.build(black_box(&scaled));
            black_box(local.def_count(&reg(0x00, 4)));
        });
    }

    for blocks in [4u32, 16, 64] {
        let scaled = synthetic_function(blocks, 12);
        let iters = match blocks {
            4 => 30_000,
            16 => 8_000,
            _ => 2_000,
        };
        let name = format!("scaling_cfg_snapshot_nblocks{blocks}");
        measure(&name, iters, || {
            let snapshot = AddressCfgSnapshot::from_pcode_cfg_builder(black_box(&scaled)).unwrap();
            black_box(snapshot.edges.len());
        });
    }

    measure_alloc("alloc_def_use_build_medium", 500, || {
        let mut local = DefUseTracker::new();
        local.build(black_box(&medium));
        black_box(local.def_count(&reg(0x00, 4)));
    });
    measure_alloc("alloc_cond_const_analyze", 1_000, || {
        let facts = analysis.analyze(black_box(&cond_func));
        black_box((facts.proven_branch_count(), facts.proven_unreachable(2)));
    });
    measure_alloc("alloc_cfg_snapshot_from_pcode", 1_000, || {
        let snapshot = AddressCfgSnapshot::from_pcode_cfg_builder(black_box(&medium)).unwrap();
        black_box(snapshot.edges.len());
    });
    measure_alloc("alloc_pcode_graph_to_dot", 100, || {
        let dot = PcodeGraph::to_dot(black_box(&medium), None);
        black_box(dot.len());
    });
}
