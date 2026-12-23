//! Microbenchmarks for `fission-sleigh` compiler helpers, packed context
//! operations, CFG construction, and packed decode round-trips on synthetic
//! in-code data (zero external deps/fixtures/spec compilation).
//!
//! Run with: `cargo bench --profile quick-release -p fission-sleigh --bench throughput`

use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::compiler::{
    content_fingerprint, parse_expanded_spec, ExpandedSpec, PreprocessedLine,
};
use fission_sleigh::packed_context::{ContextWords, PackedContextOverride};
use fission_sleigh::runtime::{
    build_cfg_blocks_from_ops, is_low_bit_code_context_field, is_terminal_control_flow,
    DecodeStopReason, DecodedFlowKind, DecodedInstruction, DecodedPcodeFunction, DecodedReference,
    DecodedReferenceKind, PackedDecodedPcodeFunction,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::path::PathBuf;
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

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 2,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(
    seq_num: u32,
    address: u64,
    opcode: PcodeOpcode,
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

fn synthetic_expanded_spec_n(constructors: usize) -> ExpandedSpec {
    let mut lines = Vec::new();
    let mut push = |text: String| {
        lines.push(PreprocessedLine {
            file: PathBuf::from("bench.slaspec"),
            line_number: lines.len() + 1,
            text,
            include_depth: 0,
        });
    };
    push("define endian=little;".to_string());
    push("define alignment=1;".to_string());
    push("define space ram type=ram_space size=4 default;".to_string());
    push("define space register type=register_space size=4;".to_string());
    push("define register offset=0 size=4 [ r0 r1 r2 r3 ];".to_string());
    push("define token instr (8) op=(0,7);".to_string());
    for i in 0..constructors as u32 {
        push(format!(":bench_op_{i} is op={i} {{ r0 = r0 + {i}; }}"));
    }
    ExpandedSpec {
        entry_spec: PathBuf::from("bench.slaspec"),
        include_manifest: Vec::new(),
        defines: BTreeMap::new(),
        lines,
    }
}

fn synthetic_cfg_ops() -> Vec<PcodeOp> {
    let mut ops = Vec::new();
    let mut seq = 0u32;
    for i in 0..16u64 {
        let address = 0x1000 + i * 4;
        ops.push(op(
            seq,
            address,
            PcodeOpcode::Copy,
            Some(reg(0x10, 8)),
            vec![reg(0x20, 8)],
        ));
        seq += 1;
        ops.push(op(
            seq,
            address,
            PcodeOpcode::IntAdd,
            Some(reg(0x20, 8)),
            vec![reg(0x20, 8), Varnode::constant(i as i64, 8)],
        ));
        seq += 1;
        if i % 4 == 3 {
            let target = if i == 15 { 0x1004 } else { address + 8 };
            ops.push(op(
                seq,
                address,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(target as i64, 8), reg(0x30, 1)],
            ));
            seq += 1;
        }
    }
    ops.push(op(seq, 0x1040, PcodeOpcode::Return, None, vec![]));
    ops
}

fn synthetic_decoded_n(count: usize) -> DecodedPcodeFunction {
    let address = 0x401000u64;
    let mut blocks = Vec::new();
    let mut instructions = Vec::new();
    let mut reachable = Vec::new();
    let mut lengths = BTreeMap::new();
    for i in 0..count as u32 {
        let addr = address + u64::from(i) * 4;
        let ops = vec![
            op(
                0,
                addr,
                PcodeOpcode::Copy,
                Some(reg(0x10 + u64::from(i) * 8, 8)),
                vec![Varnode::constant(i64::from(i), 8)],
            ),
            op(
                1,
                addr,
                PcodeOpcode::IntAdd,
                Some(reg(0x10 + u64::from(i) * 8, 8)),
                vec![reg(0x10 + u64::from(i) * 8, 8), reg(0x20, 8)],
            ),
        ];
        blocks.push(PcodeBasicBlock {
            index: i,
            start_address: addr,
            successors: if i + 1 < count as u32 {
                vec![i + 1]
            } else {
                vec![]
            },
            ops,
        });
        instructions.push(DecodedInstruction {
            address: addr,
            bytes: vec![0x90, i as u8, 0x00, 0x00],
            length: 4,
            mnemonic: format!("op{i}"),
            operands_text: "r0, r1".to_string(),
            flow_kind: DecodedFlowKind::None,
            direct_target: None,
            references: vec![DecodedReference {
                target: addr + 8,
                kind: DecodedReferenceKind::BranchTarget,
                operand_index: 1,
            }],
            pending_context_commits: vec![(addr, 0, 0xff, u32::from(i))],
            deferred_call_prefix: false,
        });
        reachable.push(addr);
        lengths.insert(addr, 4);
    }
    let mut inferred = BTreeMap::new();
    inferred.insert(0x401000, vec![0x401010, 0x401018]);
    DecodedPcodeFunction {
        function: PcodeFunction { blocks },
        instructions,
        decoded_instructions: count,
        stop_reason: DecodeStopReason::TerminalControlFlow,
        template_source_counts: BTreeMap::from([("SpecDerived".to_string(), count)]),
        reachable_instruction_addresses: reachable,
        instruction_lengths: lengths,
        inferred_indirect_edges: inferred,
        indirect_targets: BTreeSet::from([0x401010, 0x401018]),
    }
}

fn main() {
    let expanded = synthetic_expanded_spec_n(64);
    measure("parse_expanded_spec_64", 5_000, || {
        let ast = parse_expanded_spec(black_box(&expanded)).expect("synthetic spec parses");
        black_box(ast.items.len());
    });

    let payload = vec![0x5au8; 4096];
    let parts: [&[u8]; 3] = [b"fission-sleigh-bench", &payload, b"tail"];
    measure("content_fingerprint_4kib", 20_000, || {
        black_box(content_fingerprint(black_box(&parts)));
    });

    let mut context = ContextWords::ZERO;
    measure("packed_context_set_bits", 200_000, || {
        context
            .set_bits(29, 12, black_box(0xabc))
            .expect("in range");
        black_box(context.low_u64());
    });
    let context = ContextWords::from_low_u64(0x1234_5678_9abc_def0);
    measure("packed_context_shr_low_u64", 200_000, || {
        black_box(context.shr_low_u64(black_box(7)).expect("in range"));
    });
    let base = PackedContextOverride::new(0x00ff_00ff_1234_5678, 0xffff_0000_ffff_ffff);
    let pending = PackedContextOverride::new(0x0000_00aa_0000_00bb, 0x0000_00ff_0000_ffff);
    measure("packed_context_merge_override", 200_000, || {
        black_box(base.merge_override(black_box(pending)));
    });
    let mut apply_context = ContextWords::from_low_u64(0x1111_2222_3333_4444);
    let mut known = ContextWords::ZERO;
    measure("packed_context_apply_to", 200_000, || {
        base.apply_to(&mut apply_context, &mut known);
        black_box(apply_context.low_u64());
    });
    measure("packed_context_retain_flow_mask", 200_000, || {
        black_box(base.retain_flow_mask(black_box(&[0x0000_ffff, 0xffff_0000])));
    });

    measure("low_bit_code_context_field", 100_000, || {
        black_box(is_low_bit_code_context_field(black_box("TMode")));
    });
    measure("terminal_control_flow", 100_000, || {
        black_box(is_terminal_control_flow(black_box(PcodeOpcode::Return)));
    });

    let cfg_ops = synthetic_cfg_ops();
    measure("build_cfg_blocks_from_ops_36", 10_000, || {
        let blocks =
            build_cfg_blocks_from_ops(0x1000, black_box(cfg_ops.clone()), &BTreeSet::new());
        black_box(blocks.len());
    });

    let decoded = synthetic_decoded_n(8);
    measure("packed_decode_pack", 10_000, || {
        let archive = PackedDecodedPcodeFunction::pack(black_box(&decoded)).expect("packs");
        black_box(archive);
    });
    let archive = PackedDecodedPcodeFunction::pack(&decoded).expect("packs");
    measure("packed_decode_unpack", 10_000, || {
        let restored = archive.unpack().expect("unpacks");
        black_box(restored.instructions.len());
    });

    for (constructors, iters) in [(8usize, 2_000usize), (32, 800), (128, 300), (512, 100)] {
        let scaled = synthetic_expanded_spec_n(constructors);
        let name = format!("scaling_parse_expanded_spec_n{constructors}");
        measure(&name, iters, || {
            let ast = parse_expanded_spec(black_box(&scaled)).expect("scaled spec parses");
            black_box(ast.items.len());
        });
    }
    for (bytes, iters) in [(256usize, 50_000usize), (4096, 20_000), (65_536, 2_000)] {
        let payload = vec![0x5au8; bytes];
        let parts: [&[u8]; 3] = [b"fission-sleigh-bench", &payload, b"tail"];
        let name = format!("scaling_content_fingerprint_n{bytes}");
        measure(&name, iters, || {
            black_box(content_fingerprint(black_box(&parts)));
        });
    }
    for (count, iters) in [(4usize, 10_000usize), (16, 3_000), (64, 800)] {
        let scaled = synthetic_decoded_n(count);
        let name = format!("scaling_packed_decode_pack_n{count}");
        measure(&name, iters, || {
            let archive = PackedDecodedPcodeFunction::pack(black_box(&scaled)).expect("packs");
            black_box(archive);
        });
        let scaled_archive = PackedDecodedPcodeFunction::pack(&scaled).expect("packs");
        let unpack_name = format!("scaling_packed_decode_unpack_n{count}");
        measure(&unpack_name, iters, || {
            let restored = scaled_archive.unpack().expect("unpacks");
            black_box(restored.instructions.len());
        });
    }

    measure_alloc("alloc_parse_expanded_spec_64", 500, || {
        let ast = parse_expanded_spec(black_box(&expanded)).expect("synthetic spec parses");
        black_box(ast.items.len());
    });
    measure_alloc("alloc_content_fingerprint_4k", 20_000, || {
        black_box(content_fingerprint(black_box(&parts)));
    });
    measure_alloc("alloc_packed_decode_pack", 5_000, || {
        let archive = PackedDecodedPcodeFunction::pack(black_box(&decoded)).expect("packs");
        black_box(archive);
    });
    let pack_archive = PackedDecodedPcodeFunction::pack(&decoded).expect("packs");
    measure_alloc("alloc_packed_decode_unpack", 2_000, || {
        let restored = pack_archive.unpack().expect("unpacks");
        black_box(restored.instructions.len());
    });
}
