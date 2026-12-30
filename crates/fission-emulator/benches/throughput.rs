//! Microbenchmarks for `fission-emulator` softfloat/float_ops dispatch,
//! architecture lookup, tiny synthetic P-Code evaluation, memory access,
//! metrics, and taint set operations (zero external deps/fixtures).
//!
//! Run with: `cargo bench --profile quick-release -p fission-emulator --bench throughput`

use fission_emulator::arch::{ArchInfo, DefaultNan, MipsNanMode, NanPolicy};
use fission_emulator::float_ops::{float_binop, float_trunc, float_unop, int_flag_op};
use fission_emulator::loader::map_binary_to_state;
use fission_emulator::metrics::EmulatorMetrics;
use fission_emulator::pcode::eval::Evaluator;
use fission_emulator::pcode::state::MachineState;
use fission_emulator::softfloat::{self, Format, IntegralRound};
use fission_emulator::taint::{TaintSource, TaintState};
use fission_loader::loader::types::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::Solver;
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

fn reg(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn pcode_op(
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

fn synthetic_eval_ops(register_space: u64, count: u64) -> Vec<PcodeOp> {
    let mut ops = Vec::new();
    let mut seq = 0u32;
    for i in 0..count {
        let address = 0x1000 + i * 4;
        ops.push(pcode_op(
            seq,
            address,
            PcodeOpcode::Copy,
            Some(reg(register_space, 0x10, 8)),
            vec![Varnode::constant(i as i64, 8)],
        ));
        seq += 1;
        ops.push(pcode_op(
            seq,
            address,
            PcodeOpcode::IntAdd,
            Some(reg(register_space, 0x18, 8)),
            vec![reg(register_space, 0x10, 8), reg(register_space, 0x18, 8)],
        ));
        seq += 1;
    }
    ops
}

fn taint_with_sources(count: usize) -> (TaintState, u32) {
    let mut taint = TaintState::new();
    let mut set = None;
    for i in 0..count {
        let source = taint.add_source(TaintSource {
            label: format!("source_{i}"),
            pc: 0x1000 + i as u64 * 16,
            addr: 0x2000 + i as u64 * 32,
            len: 16,
        });
        set = taint.union(set, Some(source));
    }
    (taint, set.unwrap_or(0))
}

fn measure_image_mapping() {
    // Keep fixture creation outside timing. Fresh state creation/drop is included
    // in both mapping cases and separately measured as a fixed-cost control.
    const BASE: u64 = 0x400000;
    measure("image_map_empty_state", 100, || {
        black_box(MachineState::new());
    });
    measure_alloc("alloc_image_map_empty_state", 100, || {
        black_box(MachineState::new());
    });

    for (file_len, virtual_len, iters) in [
        (4096usize, 4096u64, 100usize),
        (65536, 65536, 30),
        (65536, 1048576, 10),
        (1048576, 1048576, 10),
    ] {
        let binary = LoadedBinaryBuilder::new(
            "image-mapping-bench".into(),
            DataBuffer::Heap(vec![0x5a; file_len]),
        )
        .format("RAW")
        .is_64bit(true)
        .image_base(BASE)
        .entry_point(BASE)
        .add_section(SectionInfo {
            name: ".image".into(),
            virtual_address: BASE,
            virtual_size: virtual_len,
            file_offset: 0,
            file_size: file_len as u64,
            is_executable: true,
            is_readable: true,
            is_writable: true,
        })
        .build()
        .expect("synthetic image");
        let bytes = binary.view_bytes(BASE, file_len).unwrap();
        assert_eq!(bytes.len(), file_len);
        let common = || {
            let mut state = MachineState::new();
            state
                .load_image_range(BASE, virtual_len, black_box(bytes))
                .unwrap();
            state
        };
        let generic = || {
            let mut state = MachineState::new();
            map_binary_to_state(&mut state, black_box(&binary)).unwrap();
            state
        };

        // Check the file bytes and zero tail outside the measured closures.
        // Report page counts separately from allocated bytes: sharing a page
        // need not reduce the number of logical page entries.
        for (kind, state) in [("common", common()), ("generic", generic())] {
            let ram = state.ram_space();
            assert_eq!(
                state.read_space_readonly(ram, BASE, file_len).unwrap(),
                bytes
            );
            let tail = (virtual_len - file_len as u64) as usize;
            assert!(
                state
                    .read_space_readonly(ram, BASE + file_len as u64, tail)
                    .unwrap()
                    .iter()
                    .all(|&byte| byte == 0)
            );
            println!(
                "image_map_{kind} file_bytes={file_len} virtual_bytes={virtual_len} page_entries={}",
                state.spaces.get(&ram).unwrap().pages.len()
            );
        }

        let common_case = || {
            black_box(common());
        };
        let generic_case = || {
            black_box(generic());
        };
        let suffix = format!("{file_len}_{virtual_len}");
        measure(&format!("image_map_common_{suffix}"), iters, common_case);
        measure(&format!("image_map_generic_{suffix}"), iters, generic_case);
        measure_alloc(
            &format!("alloc_image_map_common_{suffix}"),
            iters,
            common_case,
        );
        measure_alloc(
            &format!("alloc_image_map_generic_{suffix}"),
            iters,
            generic_case,
        );
    }
}

fn main() {
    measure_image_mapping();
    let a32 = 1.5f32.to_bits() as u64;
    let b32 = 2.25f32.to_bits() as u64;
    let a64 = 1.5f64.to_bits();
    let b64 = 2.25f64.to_bits();

    measure("float_binop_f32_mul", 200_000, || {
        black_box(float_binop(black_box(2), 4, a32, b32));
    });
    measure("float_binop_f64_div", 100_000, || {
        black_box(float_binop(black_box(3), 8, a64, b64));
    });
    measure("float_unop_f64_sqrt", 20_000, || {
        black_box(float_unop(black_box(2), 8, 8, a64));
    });
    measure("float_unop_f32_to_f64", 100_000, || {
        black_box(float_unop(black_box(9), 4, 8, a32));
    });
    measure("float_trunc_f64_indefinite", 100_000, || {
        black_box(float_trunc(
            Format::Double,
            black_box(u128::from(a64)),
            4,
            fission_emulator::arch::TruncOverflow::Indefinite,
        ));
    });
    measure("softfloat_binop_f64_mul", 100_000, || {
        black_box(softfloat::binop(
            fission_emulator::float_ops::FloatBinOp::Mul,
            Format::Double,
            NanPolicy::FirstOperand,
            DefaultNan::Negative,
            u128::from(a64),
            u128::from(b64),
        ));
    });
    measure("softfloat_sqrt_f64", 30_000, || {
        black_box(softfloat::sqrt(
            Format::Double,
            DefaultNan::Positive,
            black_box(u128::from(a64)),
        ));
    });
    measure("softfloat_round_integral_f64", 100_000, || {
        black_box(softfloat::round_integral(
            Format::Double,
            IntegralRound::Nearest,
            black_box(u128::from(a64)),
        ));
    });
    measure("softfloat_convert_f32_f64", 100_000, || {
        black_box(softfloat::convert(
            Format::Single,
            Format::Double,
            black_box(u128::from(a32)),
        ));
    });
    measure("int_flag_op_carry", 300_000, || {
        black_box(int_flag_op(0, 4, black_box(0xffff_ff00), black_box(0x200)));
    });

    measure("arch_from_language_id", 20_000, || {
        let info = ArchInfo::from_language_id(black_box("x86:LE:64:default"), None)
            .expect("x86 language id");
        black_box(info.pointer_size);
    });
    measure("mips_nan_mode_from_fcsr", 500_000, || {
        let mode = MipsNanMode::from_fcsr(black_box(1 << 18));
        black_box(mode.trunc_overflow());
    });

    let mut state = MachineState::new();
    let mut solver = Solver::new();
    let reg_space = state.register_space();
    let ram_space = state.ram_space();
    state
        .write_space(ram_space, 0x2000, &[0x5au8; 64])
        .expect("seed ram");

    let copy_op = pcode_op(
        0,
        0x1000,
        PcodeOpcode::Copy,
        Some(reg(reg_space, 0x10, 8)),
        vec![Varnode::constant(0x1234_5678, 8)],
    );
    measure("evaluator_step_copy", 200_000, || {
        let mut eval = Evaluator::concrete(&mut state, &mut solver);
        black_box(eval.step(black_box(&copy_op)).expect("copy step"));
    });

    let mut ops = Vec::new();
    let mut seq = 0u32;
    for i in 0..8u64 {
        let address = 0x1000 + i * 4;
        ops.push(pcode_op(
            seq,
            address,
            PcodeOpcode::Copy,
            Some(reg(reg_space, 0x10, 8)),
            vec![Varnode::constant(i as i64, 8)],
        ));
        seq += 1;
        ops.push(pcode_op(
            seq,
            address,
            PcodeOpcode::IntAdd,
            Some(reg(reg_space, 0x18, 8)),
            vec![reg(reg_space, 0x10, 8), reg(reg_space, 0x18, 8)],
        ));
        seq += 1;
    }
    measure("evaluator_step_ops_16", 50_000, || {
        let mut eval = Evaluator::concrete(&mut state, &mut solver);
        for op in &ops {
            black_box(eval.step(black_box(op)).expect("int op step"));
        }
    });

    measure("state_read_space_ram_64", 100_000, || {
        let bytes = state.read_space(ram_space, 0x2000, 64).expect("ram read");
        black_box(bytes.len());
    });
    measure("state_read_space_register_u64", 500_000, || {
        let bytes = state.read_space(reg_space, 0x10, 8).expect("register read");
        let mut padded = [0u8; 8];
        padded.copy_from_slice(&bytes);
        black_box(u64::from_le_bytes(padded));
    });
    measure("state_read_space_u64_register", 500_000, || {
        black_box(
            state
                .read_space_u64(reg_space, 0x10, 8)
                .expect("register scalar read"),
        );
    });
    measure("state_read_into_register_8", 500_000, || {
        let mut small = [0u8; 8];
        state
            .read_into(reg_space, 0x10, &mut small)
            .expect("register read");
        black_box(small);
    });
    measure_alloc("alloc_state_read_space_register_u64", 50_000, || {
        let bytes = state.read_space(reg_space, 0x10, 8).expect("register read");
        black_box(bytes);
    });
    measure_alloc("alloc_state_read_space_u64_register", 50_000, || {
        black_box(
            state
                .read_space_u64(reg_space, 0x10, 8)
                .expect("register scalar read"),
        );
    });
    measure("state_write_space_ram_64", 50_000, || {
        state
            .write_space(ram_space, 0x2000, black_box(&[0x33u8; 64]))
            .expect("ram write");
    });
    measure("state_readable_len_ram", 100_000, || {
        black_box(state.readable_len(0x2000, 128));
    });

    let mut metrics = EmulatorMetrics::default();
    for i in 0..32u32 {
        metrics.note_unimplemented(PcodeOpcode::from_flat_u32(i + 1));
        metrics.note_userop(&format!("userop_{i}"));
        metrics.note_syscall(u64::from(i));
    }
    measure("metrics_summary_line", 20_000, || {
        black_box(black_box(metrics.summary_line()).len());
    });
    measure("metrics_top_unimplemented_5", 50_000, || {
        black_box(black_box(metrics.top_unimplemented(5)).len());
    });
    measure("metrics_note_userop_existing", 300_000, || {
        metrics.note_userop(black_box("userop_7"));
    });

    let mut taint = TaintState::new();
    let a = taint.add_source(TaintSource {
        label: "stdin".to_string(),
        pc: 0x1000,
        addr: 0x2000,
        len: 16,
    });
    let b = taint.add_source(TaintSource {
        label: "argv[1]".to_string(),
        pc: 0x1010,
        addr: 0x3000,
        len: 32,
    });
    let ab = taint.union(Some(a), Some(b)).expect("non-empty union");
    measure("taint_union_two_sets", 200_000, || {
        black_box(taint.union(Some(a), Some(b)));
    });
    measure("taint_labels", 100_000, || {
        let labels = taint.labels(black_box(ab));
        black_box(labels.len());
    });
    measure("taint_controlize", 200_000, || {
        black_box(taint.controlize(black_box(ab)));
    });

    for (count, iters) in [(8u64, 50_000usize), (32, 20_000), (128, 5_000)] {
        let mut scaled_state = MachineState::new();
        let mut scaled_solver = Solver::new();
        let scaled_regs = scaled_state.register_space();
        let scaled_ops = synthetic_eval_ops(scaled_regs, count);
        let name = format!("scaling_evaluator_steps_n{count}");
        measure(&name, iters, || {
            let mut eval = Evaluator::concrete(&mut scaled_state, &mut scaled_solver);
            for op in &scaled_ops {
                black_box(eval.step(black_box(op)).expect("scaled int op step"));
            }
        });
    }
    {
        let mut scaled_state = MachineState::new();
        let scaled_ram = scaled_state.ram_space();
        let seeded = vec![0x5au8; 1024];
        scaled_state
            .write_space(scaled_ram, 0x2000, &seeded)
            .expect("seed scaled ram");
        for (size, iters) in [
            (16usize, 100_000usize),
            (64, 80_000),
            (256, 40_000),
            (1024, 15_000),
        ] {
            let name = format!("scaling_state_read_space_n{size}");
            measure(&name, iters, || {
                let bytes = scaled_state
                    .read_space(scaled_ram, 0x2000, black_box(size))
                    .expect("scaled ram read");
                black_box(bytes.len());
            });
        }
    }
    for (count, iters) in [
        (1usize, 200_000usize),
        (4, 100_000),
        (16, 40_000),
        (64, 10_000),
    ] {
        let (scaled_taint, set) = taint_with_sources(count);
        let name = format!("scaling_taint_labels_n{count}");
        measure(&name, iters, || {
            let labels = scaled_taint.labels(black_box(set));
            black_box(labels.len());
        });
    }

    measure_alloc("alloc_evaluator_step_copy", 5_000, || {
        let mut eval = Evaluator::concrete(&mut state, &mut solver);
        black_box(eval.step(black_box(&copy_op)).expect("copy step"));
    });
    measure_alloc("alloc_state_read_space_ram_64", 20_000, || {
        let bytes = state.read_space(ram_space, 0x2000, 64).expect("ram read");
        black_box(bytes.len());
    });
    measure_alloc("alloc_metrics_summary_line", 1_000, || {
        black_box(black_box(metrics.summary_line()).len());
    });
    measure_alloc("alloc_taint_labels", 10_000, || {
        let labels = taint.labels(black_box(ab));
        black_box(labels.len());
    });
}
