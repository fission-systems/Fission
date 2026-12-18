//! Microbenchmarks for `fission-pcode-ir`: block CFG facts and the p-code
//! optimizer on a synthetic 64-block function (zero external deps).
//!
//! Run with: `cargo bench --profile quick-release -p fission-pcode-ir --bench throughput`

use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::cfg::AddressCfgSnapshot;
use fission_pcode_ir::pcode::optimizer::{
    CommonSubexpressionEliminator, CopyPropagator, DeadCodeEliminator, DefUseTracker,
    OptimizationRules,
};
use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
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

const BLOCK_COUNT: usize = 64;
const BLOCK_BASE: u64 = 0x1000;
const BLOCK_STRIDE: u64 = 0x40;

fn reg(offset: u64) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn uni(offset: u64) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn target_vn(address: u64) -> Varnode {
    Varnode {
        space_id: 3,
        offset: address,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn block_address(index: usize) -> u64 {
    BLOCK_BASE + BLOCK_STRIDE * index as u64
}

fn synthetic_function(blocks: usize) -> PcodeFunction {
    let mut pcode_blocks = Vec::with_capacity(blocks);
    for block_idx in 0..blocks {
        let start = block_address(block_idx);
        let mut ops = Vec::with_capacity(16);
        let base = (block_idx as u64) * 128;
        let mut prev = reg(8);
        for k in 0..12u64 {
            let out = uni(base + k + 1);
            let src = reg(8 + (k % 4) * 8);
            let constant = Varnode::constant((block_idx as i64).wrapping_add(k as i64), 8);
            let new_op = match k % 4 {
                0 => op(PcodeOpcode::Copy, Some(out.clone()), vec![src.clone()]),
                1 => op(
                    PcodeOpcode::IntAdd,
                    Some(out.clone()),
                    vec![prev.clone(), constant],
                ),
                2 => op(
                    PcodeOpcode::IntXor,
                    Some(out.clone()),
                    vec![prev.clone(), src.clone()],
                ),
                _ => op(
                    PcodeOpcode::IntMult,
                    Some(out.clone()),
                    vec![src.clone(), Varnode::constant(1, 8)],
                ),
            };
            prev = out.clone();
            let mut new_op = new_op;
            new_op.seq_num = ops.len() as u32;
            new_op.address = start + ops.len() as u64;
            ops.push(new_op);
        }

        let last = block_idx + 1 == blocks;
        let term = if last {
            op(PcodeOpcode::Return, None, vec![])
        } else if block_idx % 3 == 0 {
            let jump = (block_idx + 2).min(blocks - 1);
            let mut t = op(
                PcodeOpcode::CBranch,
                None,
                vec![target_vn(block_address(jump)), reg(8)],
            );
            t.address = start + ops.len() as u64;
            t.seq_num = ops.len() as u32;
            ops.push(t);
            continue;
        } else {
            op(
                PcodeOpcode::Branch,
                None,
                vec![target_vn(block_address(block_idx + 1))],
            )
        };
        let mut term = term;
        term.address = start + ops.len() as u64;
        term.seq_num = ops.len() as u32;
        ops.push(term);

        pcode_blocks.push(PcodeBasicBlock {
            index: block_idx as u32,
            start_address: start,
            successors: vec![],
            ops,
        });
    }
    let func = PcodeFunction {
        blocks: pcode_blocks,
    };
    func.validate().expect("synthetic p-code must be valid");
    func
}

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..iters.min(72) {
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
    let func = synthetic_function(BLOCK_COUNT);
    let address_to_index = build_address_to_index_map(&func);
    let layout_fallthrough = build_layout_fallthrough_map(&func);

    measure("cfg_address_to_index_map_64", 20_000, || {
        black_box(build_address_to_index_map(black_box(&func)).len());
    });

    measure("cfg_successor_predecessor_map_64", 10_000, || {
        let succ =
            build_successor_index_map(black_box(&func), &address_to_index, &layout_fallthrough);
        let pred = build_predecessor_index_map(&succ);
        black_box((succ.len(), pred.len()));
    });

    measure("cfg_snapshot_builder_64", 2_000, || {
        black_box(
            AddressCfgSnapshot::from_pcode_cfg_builder(black_box(&func))
                .expect("synthetic function has blocks"),
        );
    });

    measure("cfg_snapshot_structuring_64", 1_000, || {
        black_box(AddressCfgSnapshot::from_pcode_structuring(black_box(&func)));
    });

    measure("clone_fixture_64", 5_000, || {
        black_box(func.clone());
    });

    let mut def_use = DefUseTracker::new();
    measure("optimizer_def_use_64", 1_000, || {
        def_use.build_with_live_outs(black_box(&func), &[]);
        black_box(def_use.is_written(&reg(8)));
    });

    let mut tracker_for_copy = DefUseTracker::new();
    tracker_for_copy.build_with_live_outs(&func, &[]);
    let copy_propagator = CopyPropagator::new();
    measure("optimizer_copy_propagation_64", 1_000, || {
        let mut work = func.clone();
        black_box(copy_propagator.eliminate(&mut work, &tracker_for_copy));
    });

    let mut cse = CommonSubexpressionEliminator::new();
    measure("optimizer_cse_64", 1_000, || {
        let mut work = func.clone();
        black_box(cse.eliminate(&mut work));
    });

    let dead_code = DeadCodeEliminator::new();
    measure("optimizer_dead_code_64", 1_000, || {
        let mut work = func.clone();
        let mut modified = false;
        dead_code.eliminate(&mut work, &mut modified);
        black_box(modified);
    });

    let rules = OptimizationRules::new();
    let first_op = &func.blocks[0].ops[1];
    measure("optimizer_rules_first_op", 20_000, || {
        black_box(rules.try_optimize(black_box(first_op)));
    });

    for &blocks in &[16usize, 64, 256] {
        let scaled = synthetic_function(blocks);
        let scaled_addr = build_address_to_index_map(&scaled);
        let scaled_layout = build_layout_fallthrough_map(&scaled);
        let name = format!("scaling_successor_map_n{blocks}");
        let iters = match blocks {
            16 => 10_000,
            64 => 5_000,
            _ => 1_000,
        };
        measure(&name, iters, || {
            let succ = build_successor_index_map(black_box(&scaled), &scaled_addr, &scaled_layout);
            let pred = build_predecessor_index_map(&succ);
            black_box((succ.len(), pred.len()));
        });
    }

    let mut scaling_cse = CommonSubexpressionEliminator::new();
    for &blocks in &[16usize, 64, 256] {
        let scaled = synthetic_function(blocks);
        let name = format!("scaling_cse_n{blocks}");
        let iters = match blocks {
            16 => 3_000,
            64 => 1_000,
            _ => 200,
        };
        measure(&name, iters, || {
            let mut work = scaled.clone();
            black_box(scaling_cse.eliminate(&mut work));
        });
    }

    measure_alloc("alloc_address_to_index_map_64", 1_000, || {
        black_box(build_address_to_index_map(black_box(&func)).len());
    });

    measure_alloc("alloc_successor_predecessor_map_64", 500, || {
        let succ =
            build_successor_index_map(black_box(&func), &address_to_index, &layout_fallthrough);
        let pred = build_predecessor_index_map(&succ);
        black_box((succ.len(), pred.len()));
    });

    measure_alloc("alloc_cfg_snapshot_builder_64", 500, || {
        black_box(
            AddressCfgSnapshot::from_pcode_cfg_builder(black_box(&func))
                .expect("synthetic function has blocks"),
        );
    });

    measure_alloc("alloc_cse_64", 300, || {
        let mut work = func.clone();
        black_box(cse.eliminate(&mut work));
    });
}
