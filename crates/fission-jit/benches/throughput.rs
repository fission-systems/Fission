//! Zero-dependency micro benchmark for `fission-jit` (ADR 0029):
//! - single-pass TB compile throughput (`blocks/s`, `ns/block`)
//! - direct-mapped L1 `SoftTlb` lookup throughput (`M lookups/s`)

use std::hint::black_box;
use std::time::Instant;

use fission_jit::{BlockCompiler, HostAbi, SoftTlb};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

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

fn main() {
    let ops = vec![
        op(
            PcodeOpcode::IntAdd,
            vec![reg_vn(0, 8), Varnode::constant(1, 8)],
            Some(reg_vn(0, 8)),
        ),
        op(
            PcodeOpcode::IntCarry,
            vec![reg_vn(0, 8), reg_vn(8, 8)],
            Some(reg_vn(16, 1)),
        ),
        op(
            PcodeOpcode::IntXor,
            vec![reg_vn(0, 8), reg_vn(24, 8)],
            Some(reg_vn(24, 8)),
        ),
        op(
            PcodeOpcode::Load,
            vec![Varnode::constant(3, 8), reg_vn(8, 8)],
            Some(reg_vn(32, 8)),
        ),
        op(
            PcodeOpcode::Store,
            vec![Varnode::constant(3, 8), reg_vn(8, 8), reg_vn(32, 8)],
            None,
        ),
        op(
            PcodeOpcode::IntLess,
            vec![reg_vn(0, 8), Varnode::constant(100, 8)],
            Some(reg_vn(40, 1)),
        ),
        op(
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
        ),
    ];

    let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
    // Warm up.
    for _ in 0..1_000 {
        black_box(compiler.compile(0x1000, &ops, 0x1010, 7).unwrap());
    }
    let iters = 50_000u64;
    let t0 = Instant::now();
    for i in 0..iters {
        black_box(compiler.compile(0x1000 + i, &ops, 0x1010 + i, 7).unwrap());
    }
    let dt = t0.elapsed();
    let ns_per_block = dt.as_nanos() as f64 / iters as f64;
    let blocks_per_sec = iters as f64 / dt.as_secs_f64();
    println!("compile_win64_tb (7 ops): {ns_per_block:.1} ns/block ({blocks_per_sec:.0} blocks/s)");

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
