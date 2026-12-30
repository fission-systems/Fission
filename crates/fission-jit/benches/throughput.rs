//! Zero-dependency micro, scaling, and allocation benchmark for `fission-jit` (ADR 0029):
//! - single-pass Win64 TB compile latency (`mean`/`p50`/`p95`/`min`, `blocks/s`, `allocs/op`, `bytes/op`)
//! - TB compile scaling across block sizes (7, 32, 128 ops)
//! - direct-mapped L1 `SoftTlb` lookup throughput (`M lookups/s`)

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fission_jit::{BlockCompiler, HostAbi, SoftTlb};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

struct CountingAlloc;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static DEALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

// SAFETY: forwards every allocation and deallocation directly to `std::alloc::System`
// while tracking totals with relaxed atomics.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: forwarded directly to `std::alloc::System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        // SAFETY: forwarded directly to `std::alloc::System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn reset_alloc_counters() {
    ALLOC_COUNT.store(0, Ordering::Relaxed);
    DEALLOC_COUNT.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
}

fn snapshot_alloc_counters() -> (u64, u64, u64) {
    (
        ALLOC_COUNT.load(Ordering::Relaxed),
        DEALLOC_COUNT.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
    )
}

fn reg_vn(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 2,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(opcode: PcodeOpcode, inputs: Vec<Varnode>, output: Option<Varnode>) -> PcodeOp {
    PcodeOp {
        opcode,
        inputs,
        output,
        address: 0x1000,
        seq_num: 0,
        asm_mnemonic: None,
    }
}

fn make_tb_ops(count: usize) -> Vec<PcodeOp> {
    let mut ops = Vec::with_capacity(count);
    for i in 0..count.saturating_sub(1) {
        let r = ((i % 4) * 8) as u64;
        let next = (((i + 1) % 4) * 8) as u64;
        match i % 5 {
            0 => ops.push(op(
                PcodeOpcode::IntAdd,
                vec![reg_vn(r, 8), Varnode::constant(1, 8)],
                Some(reg_vn(r, 8)),
            )),
            1 => ops.push(op(
                PcodeOpcode::IntCarry,
                vec![reg_vn(r, 8), reg_vn(next, 8)],
                Some(reg_vn(16, 1)),
            )),
            2 => ops.push(op(
                PcodeOpcode::IntXor,
                vec![reg_vn(r, 8), reg_vn(next, 8)],
                Some(reg_vn(next, 8)),
            )),
            3 => ops.push(op(
                PcodeOpcode::Load,
                vec![Varnode::constant(3, 8), reg_vn(next, 8)],
                Some(reg_vn(32, 8)),
            )),
            _ => ops.push(op(
                PcodeOpcode::Store,
                vec![Varnode::constant(3, 8), reg_vn(next, 8), reg_vn(32, 8)],
                None,
            )),
        }
    }
    ops.push(op(
        PcodeOpcode::CBranch,
        vec![
            Varnode {
                space_id: 3,
                offset: 0x1000,
                size: 8,
                is_constant: false,
                constant_val: 0,
            },
            reg_vn(40, 1),
        ],
        None,
    ));
    ops
}

fn bench_compile(name: &str, op_count: usize, iters: u64) {
    let ops = make_tb_ops(op_count);
    let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
    let mut reusable = compiler
        .compile(0x1000, &ops, 0x1010, op_count as i32)
        .unwrap();
    for _ in 0..500 {
        compiler
            .compile_into(0x1000, &ops, 0x1010, op_count as i32, &mut reusable)
            .unwrap();
        black_box(&reusable);
    }

    let batches = 64usize;
    let per_batch = (iters / batches as u64).max(1);
    let mut samples_ns = Vec::with_capacity(batches);
    let mut code_bytes = 0usize;

    reset_alloc_counters();
    let t_total = Instant::now();
    for b in 0..batches {
        let tb = Instant::now();
        for i in 0..per_batch {
            compiler
                .compile_into(
                    0x1000 + (b as u64) * per_batch + i,
                    &ops,
                    0x1010 + i,
                    op_count as i32,
                    &mut reusable,
                )
                .unwrap();
            code_bytes = reusable.code.len();
            black_box(&reusable);
        }
        samples_ns.push(tb.elapsed().as_nanos() as f64 / per_batch as f64);
    }
    let dt = t_total.elapsed();
    let (allocs, deallocs, bytes) = snapshot_alloc_counters();
    let total_ops = batches as u64 * per_batch;
    samples_ns.sort_by(f64::total_cmp);
    let mean = samples_ns.iter().sum::<f64>() / batches as f64;
    let min = samples_ns[0];
    let p50 = samples_ns[batches / 2];
    let p95 = samples_ns[(batches * 95) / 100];
    let blocks_per_sec = total_ops as f64 / dt.as_secs_f64();

    println!(
        "{name} ({op_count} ops, {code_bytes}B): mean={mean:.1}ns p50={p50:.1}ns p95={p95:.1}ns min={min:.1}ns ({blocks_per_sec:.0} blocks/s) allocs/op={:.2} deallocs/op={:.2} bytes/op={:.1}",
        allocs as f64 / total_ops as f64,
        deallocs as f64 / total_ops as f64,
        bytes as f64 / total_ops as f64,
    );
}

fn main() {
    bench_compile("compile_win64_tb", 7, 50_000);
    bench_compile("compile_win64_tb", 32, 20_000);
    bench_compile("compile_win64_tb", 128, 5_000);

    // SoftTLB hit rate benchmark.
    let mut tlb = SoftTlb::new();
    let page = vec![0u8; 4096];
    let base = page.as_ptr() as usize;
    for i in 0..64u64 {
        tlb.insert(i << 12, base, true, false);
    }
    let lookups = 5_000_000u64;
    let t1 = Instant::now();
    let mut acc = 0u64;
    for i in 0..lookups {
        let va = ((i & 63) << 12) | (i & 0xFF8);
        if let Some(hva) = tlb.lookup(va, (i & 1) == 0) {
            acc = acc.wrapping_add(hva);
        }
    }
    let dt1 = t1.elapsed();
    black_box(acc);
    let m_per_sec = lookups as f64 / dt1.as_secs_f64() / 1e6;
    println!(
        "soft_tlb_lookup (64-page hot): {m_per_sec:.1} M lookups/s (hit_rate={:.2}%)",
        tlb.hit_rate() * 100.0
    );
}
