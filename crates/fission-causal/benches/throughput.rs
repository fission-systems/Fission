//! Microbenchmarks for `fission-causal`: backward dynamic slicing over a
//! synthetic trace, candidate/input helpers, control-flow classification,
//! symbolic expression helpers, and JSON contract (de)serialization.
//!
//! Run with: `cargo bench --profile quick-release -p fission-causal --bench throughput`

use fission_causal::cfg::{Flow, flow_of};
use fission_causal::contract::{SinkObservation, SinkSpec};
use fission_causal::machine::SyscallEvent;
use fission_causal::slice;
use fission_causal::symbolic::{PathBranch, input_expr};
use fission_causal::trace::{Access, EndState, InputByte, StepRecord, Trace, environment_class};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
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

fn synthetic_trace(step_count: usize, input_count: usize) -> Trace {
    const BASE: u64 = 0x600000;
    let mut steps = Vec::with_capacity(step_count);
    for i in 0..step_count {
        let addr = BASE + (i as u64) * 8;
        let prev = addr.wrapping_sub(8);
        let pc = 0x401000 + (i as u64) * 4;
        let flow = if i + 1 == step_count {
            Flow::Return
        } else if i % 8 == 7 {
            Flow::CBranch { target: pc + 8 }
        } else {
            Flow::Fall
        };
        let next_pc = match flow {
            Flow::Return => pc,
            Flow::CBranch { target } if i % 16 == 7 => target,
            _ => pc + 4,
        };
        steps.push(StepRecord {
            step: i as u64,
            pc,
            uses: if i == 0 {
                Vec::new()
            } else {
                vec![Access::Mem { addr: prev, len: 1 }]
            },
            defs: vec![Access::Mem { addr, len: 1 }],
            flow,
            next_pc,
            syscalls: Vec::new(),
            input: if i < input_count {
                vec![InputByte { addr, offset: i }]
            } else {
                Vec::new()
            },
            compare_consts: if i % 8 == 7 {
                vec![0, 1, 0x7f]
            } else {
                Vec::new()
            },
            cd_parent: if i >= 8 && (i % 8 == 0 || i % 8 == 1) {
                Some((i - 1) as u64)
            } else {
                None
            },
            address_regs: vec![0x10],
            direct_addresses: vec![Some(addr)],
            fault: None,
        });
    }
    let sink_step = steps.len() as u64;
    let last = BASE + (step_count.saturating_sub(1) as u64) * 8;
    Trace {
        steps,
        sink_step,
        criterion: vec![Access::Mem { addr: last, len: 1 }],
        observation: SinkObservation::Holds {
            detail: "synthetic sink".into(),
        },
        end: EndState::Exited { code: Some(0) },
        inputs: (0..input_count)
            .map(|i| InputByte {
                addr: BASE + (i as u64) * 8,
                offset: i,
            })
            .collect(),
        stdout: Vec::new(),
    }
}

fn main() {
    let trace = synthetic_trace(256, 64);
    let full = slice::backward(&trace, trace.steps.len() as u64, &trace.criterion, false);
    let partial = slice::backward(&trace, 128, &trace.criterion, false);

    measure("slice_backward_256", 500, || {
        black_box(slice::backward(
            black_box(&trace),
            trace.steps.len() as u64,
            black_box(&trace.criterion),
            false,
        ));
    });

    measure("slice_backward_control_256", 500, || {
        black_box(slice::backward(
            black_box(&trace),
            trace.steps.len() as u64,
            black_box(&trace.criterion),
            true,
        ));
    });

    measure("slice_input_offset_at", 5_000, || {
        black_box(slice::input_offset_at(
            black_box(&trace),
            0x600000 + 64 * 8,
            128,
        ));
    });

    measure("slice_slice_inputs_256", 500, || {
        black_box(slice::slice_inputs(black_box(&trace), black_box(&full)));
    });

    measure("slice_unsliced_inputs_256", 500, || {
        black_box(slice::unsliced_inputs(
            black_box(&trace),
            black_box(&partial),
        ));
    });

    measure("slice_input_dependent_branches", 500, || {
        black_box(slice::input_dependent_branches(black_box(&trace), 256));
    });

    let original = [0x12u8, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    let pool = [0u64, 1, 7, 0x7f, 0xff];
    measure("slice_alternatives_8b", 20_000, || {
        black_box(slice::alternatives(
            black_box(&original),
            black_box(&pool),
            16,
        ));
    });

    let syscall = SyscallEvent {
        pc: 0x401000,
        number: 0,
        name: Some("read"),
        args: [0, 0x600000, 8, 0, 0, 0],
    };
    measure("trace_environment_class", 100_000, || {
        black_box(environment_class(black_box("read"), &syscall));
    });

    let branch = PathBranch {
        step: 10,
        pc: 0x401020,
        taken: true,
        cond: input_expr(3),
    };
    measure("symbolic_path_branch_as_taken", 50_000, || {
        black_box(branch.as_taken());
    });

    measure("symbolic_input_expr", 100_000, || {
        black_box(input_expr(black_box(3)));
    });

    let varnode = |offset: u64, is_constant: bool| Varnode {
        space_id: 2,
        offset,
        size: 8,
        is_constant,
        constant_val: 0,
    };
    let cbranch = vec![PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CBranch,
        address: 0x401000,
        output: None,
        inputs: vec![varnode(0x401010, false)],
        asm_mnemonic: None,
    }];
    measure("cfg_flow_of_cbranch", 50_000, || {
        black_box(flow_of(black_box(&cbranch), 2));
    });

    let sink_json = r#"{"kind":"memory_value","addr":4096,"len":4,"predicate":{"kind":"equals","bytes":[1,0,0,0]},"at":{"kind":"exit"}}"#;
    measure("contract_sink_parse", 20_000, || {
        let sink: SinkSpec = serde_json::from_str(black_box(sink_json)).unwrap();
        black_box(sink);
    });

    let sink: SinkSpec = serde_json::from_str(sink_json).unwrap();
    measure("contract_sink_serialize", 20_000, || {
        black_box(serde_json::to_string(black_box(&sink)).unwrap());
    });

    for &(steps, iters) in &[(64usize, 1_000usize), (256, 500), (1_024, 150), (4_096, 50)] {
        let scaled_trace = synthetic_trace(steps, steps / 4);
        let scaled_end = scaled_trace.steps.len() as u64;
        let name = format!("scaling_slice_backward_n{steps}");
        measure(&name, iters, || {
            black_box(slice::backward(
                black_box(&scaled_trace),
                scaled_end,
                black_box(&scaled_trace.criterion),
                false,
            ));
        });
    }

    for &(width, iters) in &[
        (1usize, 10_000usize),
        (4, 10_000),
        (8, 10_000),
        (16, 10_000),
    ] {
        let scaled_original: Vec<u8> = (0..width)
            .map(|i| (0x12u16 + i as u16 * 0x21) as u8)
            .collect();
        let name = format!("scaling_slice_alternatives_n{width}");
        measure(&name, iters, || {
            black_box(slice::alternatives(
                black_box(&scaled_original),
                black_box(&pool),
                16,
            ));
        });
    }

    measure_alloc("alloc_slice_backward_256", 200, || {
        black_box(slice::backward(
            black_box(&trace),
            trace.steps.len() as u64,
            black_box(&trace.criterion),
            false,
        ));
    });
    measure_alloc("alloc_input_dependent_branches", 200, || {
        black_box(slice::input_dependent_branches(black_box(&trace), 256));
    });
    measure_alloc("alloc_slice_alternatives_8b", 2_000, || {
        black_box(slice::alternatives(
            black_box(&original),
            black_box(&pool),
            16,
        ));
    });
    measure_alloc("alloc_contract_sink_parse", 1_000, || {
        let sink: SinkSpec = serde_json::from_str(black_box(sink_json)).unwrap();
        black_box(sink);
    });
}
