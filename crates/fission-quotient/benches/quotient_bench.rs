//! Microbenchmarks for `fission-quotient` boundary layout, call models, active
//! learning and symbolic summary/factor on tiny synthetic inputs (zero external
//! files or dependencies).
//!
//! Run with: `cargo bench --profile quick-release -p fission-quotient --bench quotient_bench`

use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_quotient::boundary::{RegisterSlot, ReturnAddress};
use fission_quotient::calls::{CallModel, CallSiteModel, CalleeClass};
use fission_quotient::learn::{Learned, Learner};
use fission_quotient::oracle::{MembershipOracle, Observation, StepRecord, Symbol};
use fission_quotient::srqa::{factor, slot_value};
use fission_quotient::summary::summarize;
use fission_quotient::{
    AbiModel, CallFacts, ContextRegion, InputPort, PointerRegion, QuotientBoundary, QuotientBudget,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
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

struct CounterOracle {
    states: usize,
    steps: u64,
}

impl MembershipOracle for CounterOracle {
    fn run(&mut self, word: &[Symbol]) -> anyhow::Result<Vec<StepRecord>> {
        let mut state = 0usize;
        let mut records = Vec::with_capacity(word.len());
        for symbol in word {
            self.steps += 1;
            let input = symbol.first().copied().unwrap_or(0) as usize;
            state = if input == 0 {
                (state + 1) % self.states
            } else {
                state
            };
            records.push(StepRecord {
                observation: Observation::returned(state as u64),
                context: vec![state as u8],
            });
        }
        Ok(records)
    }

    fn steps(&self) -> u64 {
        self.steps
    }
}

fn learn_counter(alphabet: &[Vec<u64>], states: usize) -> (usize, u64) {
    let mut learner = Learner::new(alphabet.to_vec(), vec![0]);
    let mut oracle = CounterOracle { states, steps: 0 };
    loop {
        let Learned::Hypothesis(hypothesis) =
            learner.learn(&mut oracle, 64).expect("learning finishes")
        else {
            panic!("counter should learn within 64 states");
        };
        let mut candidates = Vec::new();
        let mut words = vec![Vec::<usize>::new()];
        for _ in 0..states.min(5) {
            candidates.extend(words.iter().cloned());
            let mut longer = Vec::new();
            for word in &words {
                for symbol in 0..alphabet.len() {
                    let mut next = word.clone();
                    next.push(symbol);
                    longer.push(next);
                }
            }
            words = longer;
        }
        for len in 1..=states + 2 {
            let zeros = vec![0usize; len];
            candidates.push(zeros.clone());
            let mut with_alt = zeros.clone();
            with_alt[len - 1] = 1 % alphabet.len();
            candidates.push(with_alt);
            if len >= 2 {
                let mut with_leading_alt = zeros;
                with_leading_alt[0] = 1 % alphabet.len();
                candidates.push(with_leading_alt);
            }
        }
        let mut counterexample = None;
        for word in &candidates {
            let symbols: Vec<Symbol> = word.iter().map(|&s| alphabet[s].clone()).collect();
            let real: Vec<Observation> = oracle
                .run(&symbols)
                .expect("oracle runs")
                .into_iter()
                .map(|record| record.observation)
                .collect();
            if hypothesis.run_from(0, word).0 != real {
                counterexample = Some(word.clone());
                break;
            }
        }
        match counterexample {
            None => return (hypothesis.states.len(), learner.queries()),
            Some(word) => learner
                .process_counterexample(&mut oracle, &hypothesis, &word)
                .expect("counterexample refines the hypothesis"),
        }
    }
}

fn synthetic_boundary() -> QuotientBoundary {
    QuotientBoundary {
        entry: 0x1000,
        inputs: vec![InputPort {
            name: "cmd".to_string(),
            arg_index: 1,
            bits: 32,
        }],
        context: ContextRegion {
            arg_index: 0,
            initial: vec![0; 16],
        },
        output_bits: 32,
        regions: vec![
            PointerRegion {
                parent: None,
                field: 8,
                initial: vec![0; 16],
                discovered: false,
                address: None,
                register: None,
            },
            PointerRegion {
                parent: Some(0),
                field: 0,
                initial: vec![0; 16],
                discovered: true,
                address: None,
                register: None,
            },
            PointerRegion {
                parent: None,
                field: 0,
                initial: vec![0; 16],
                discovered: true,
                address: Some(0x2000),
                register: None,
            },
        ],
    }
}

fn synthetic_abi() -> AbiModel {
    let rsp = RegisterSlot {
        name: "RSP".to_string(),
        offset: 0x20,
        size: 8,
    };
    let rdi = RegisterSlot {
        name: "RDI".to_string(),
        offset: 0x38,
        size: 8,
    };
    let esi = RegisterSlot {
        name: "ESI".to_string(),
        offset: 0x30,
        size: 4,
    };
    let rax = RegisterSlot {
        name: "RAX".to_string(),
        offset: 0x0,
        size: 4,
    };
    let registers = vec![rax.clone(), rsp.clone(), esi.clone(), rdi.clone()];
    AbiModel {
        ram_space: 3,
        register_space: 2,
        big_endian: false,
        pointer_bits: 64,
        stack_pointer: rsp,
        arguments: vec![rdi, esi],
        return_value: rax,
        return_address: ReturnAddress::Stack,
        preserved: Vec::new(),
        killed: Vec::new(),
        registers,
        noop_userops: Default::default(),
        entry_register_bits: Vec::new(),
        call_return_register_bits: Vec::new(),
    }
}

fn synthetic_pcode() -> PcodeFunction {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: 2,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let unique = |offset: u64, size: u32| Varnode {
        space_id: 5,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              opcode: PcodeOpcode,
              address: u64,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let esi = reg(0x30, 4);
    let rax = reg(0x0, 4);
    let t0 = unique(0, 4);
    let t2 = unique(8, 1);
    let branch_target = Varnode {
        space_id: 3,
        offset: 0x1010,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let block0 = PcodeBasicBlock {
        index: 0,
        start_address: 0x1000,
        successors: vec![1, 2],
        ops: vec![
            op(
                0,
                PcodeOpcode::Load,
                0x1000,
                Some(t0.clone()),
                vec![Varnode::constant(0, 8), rdi],
            ),
            op(
                1,
                PcodeOpcode::IntLess,
                0x1004,
                Some(t2.clone()),
                vec![t0.clone(), esi.clone()],
            ),
            op(
                2,
                PcodeOpcode::CBranch,
                0x1008,
                None,
                vec![branch_target, t2],
            ),
        ],
    };
    let block1 = PcodeBasicBlock {
        index: 1,
        start_address: 0x1010,
        successors: Vec::new(),
        ops: vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                0x1010,
                Some(rax.clone()),
                vec![t0.clone(), esi.clone()],
            ),
            op(1, PcodeOpcode::Return, 0x1014, None, vec![rax.clone()]),
        ],
    };
    let block2 = PcodeBasicBlock {
        index: 2,
        start_address: 0x1020,
        successors: Vec::new(),
        ops: vec![
            op(0, PcodeOpcode::Copy, 0x1020, Some(rax.clone()), vec![t0]),
            op(1, PcodeOpcode::Return, 0x1024, None, vec![rax]),
        ],
    };
    PcodeFunction {
        blocks: vec![block0, block1, block2],
    }
}

fn synthetic_call_model(site_count: usize) -> CallModel {
    let mut sites = BTreeMap::new();
    for index in 0..site_count as u64 {
        sites.insert(
            0x1000 + index * 0x10,
            CallSiteModel {
                site: 0x1000 + index * 0x10,
                target: 0x2000 + index * 0x10,
                callee: (index % 2 == 0).then(|| format!("callee_{index}")),
                class: match index % 3 {
                    0 => CalleeClass::Library,
                    1 => CalleeClass::Unknown,
                    _ => CalleeClass::NoReturn,
                },
                tail: index % 2 == 1,
                arg_bits: vec![64, 32, 0, 64],
            },
        );
    }
    CallModel { sites }
}

fn main() {
    let boundary = synthetic_boundary();
    let layout = boundary.layout();
    let initial_memory = boundary.initial_memory();

    measure("boundary_layout_regions", 100_000, || {
        let layout = boundary.layout();
        black_box((layout.bases.len(), layout.fields.len(), layout.len));
    });

    measure("boundary_initial_memory", 100_000, || {
        let memory = boundary.initial_memory();
        black_box(memory.len());
    });

    measure("boundary_region_name_depth", 100_000, || {
        let name = boundary.region_name(1);
        black_box((name.len(), boundary.region_depth(1)));
    });

    let site = CallSiteModel {
        site: 0x1008,
        target: 0x2000,
        callee: Some("memcpy".to_string()),
        class: CalleeClass::Library,
        tail: false,
        arg_bits: vec![64, 32, 0, 64],
    };
    let registers = [0x1122_3344_5566_7788u64, 0xdead_beef, 7, 9];
    measure("call_site_observe", 500_000, || {
        black_box(site.observe(black_box(&registers)));
    });

    let mut sites = BTreeMap::new();
    for index in 0..8u64 {
        sites.insert(
            0x1000 + index * 0x10,
            CallSiteModel {
                site: 0x1000 + index * 0x10,
                target: 0x2000 + index * 0x10,
                callee: (index % 2 == 0).then(|| format!("callee_{index}")),
                class: match index % 3 {
                    0 => CalleeClass::Library,
                    1 => CalleeClass::Unknown,
                    _ => CalleeClass::NoReturn,
                },
                tail: index % 2 == 1,
                arg_bits: vec![64, 32, 0, 64],
            },
        );
    }
    let call_model = CallModel { sites };
    measure("call_model_classes_8_sites", 200_000, || {
        black_box(call_model.classes().len());
    });

    let alphabet = vec![vec![0], vec![1]];
    let learned = learn_counter(&alphabet, 8);
    assert_eq!(learned.0, 8);
    measure("learner_learn_counter_8_states", 50, || {
        let states = learn_counter(&alphabet, 8).0;
        assert_eq!(states, 8);
        black_box(states);
    });

    let mut learner = Learner::new(alphabet.clone(), vec![0]);
    let mut oracle = CounterOracle {
        states: 8,
        steps: 0,
    };
    let Learned::Hypothesis(hypothesis) =
        learner.learn(&mut oracle, 16).expect("learning finishes")
    else {
        panic!("counter should learn within 16 states");
    };
    let word = [0usize, 0, 1, 0, 0, 1, 0, 0];
    measure("hypothesis_run_word_8", 100_000, || {
        let (observations, state) = hypothesis.run_from(0, black_box(&word));
        black_box((observations.len(), state));
    });

    let abi = synthetic_abi();
    let pcode = synthetic_pcode();
    let budget = QuotientBudget::default();
    let calls = CallFacts::default();
    let image = |_: u64, _: usize| -> Option<Vec<u8>> { None };
    let summary = summarize(&pcode, &abi, &boundary, &budget, &calls, &image)
        .expect("synthetic slice summarizes");
    assert_eq!(summary.paths.len(), 2);
    let roles = factor(&summary);

    measure("summarize_branch_2_paths", 200, || {
        let summary = summarize(
            black_box(&pcode),
            black_box(&abi),
            black_box(&boundary),
            black_box(&budget),
            black_box(&calls),
            &image,
        )
        .expect("synthetic slice summarizes");
        black_box(summary.paths.len());
    });

    measure("factor_synthetic_summary", 10_000, || {
        let roles = factor(black_box(&summary));
        black_box((roles.control.len(), roles.data.len()));
    });

    measure("summary_names", 10_000, || {
        let names = summary.names(black_box(&boundary));
        black_box(names.len());
    });

    measure("slot_value_u32_le", 500_000, || {
        black_box(slot_value(black_box(&initial_memory), 0, 4, false));
    });

    for (states, iters) in [(4usize, 50usize), (8, 30), (16, 8)] {
        let name = format!("scaling_learner_learn_n{states}");
        measure(&name, iters, || {
            let learned_states = learn_counter(&alphabet, states).0;
            assert_eq!(learned_states, states);
            black_box(learned_states);
        });
    }

    for (sites_count, iters) in [(8usize, 200_000usize), (32, 100_000), (128, 30_000)] {
        let scaled = synthetic_call_model(sites_count);
        let name = format!("scaling_call_model_classes_n{sites_count}");
        measure(&name, iters, || {
            black_box(scaled.classes().len());
        });
    }

    measure_alloc("alloc_boundary_initial_memory", 20_000, || {
        black_box(boundary.initial_memory().len());
    });
    measure_alloc("alloc_call_model_classes_8_sites", 20_000, || {
        black_box(call_model.classes().len());
    });
    measure_alloc("alloc_factor_synthetic_summary", 5_000, || {
        let roles = factor(black_box(&summary));
        black_box((roles.control.len(), roles.data.len()));
    });
    measure_alloc("alloc_summarize_branch_2_paths", 100, || {
        let summary = summarize(
            black_box(&pcode),
            black_box(&abi),
            black_box(&boundary),
            black_box(&budget),
            black_box(&calls),
            &image,
        )
        .expect("synthetic slice summarizes");
        black_box(summary.paths.len());
    });

    black_box((layout.len, roles.control.len()));
}
