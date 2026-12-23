//! Microbenchmarks for `fission-dir`: concrete scalar interpretation/diff,
//! symbolic lowering and equivalence, typed vector lane/tree evaluation, and
//! formal bit-vector obligation helpers over tiny synthetic IR/data.
//!
//! Run with: `cargo bench --profile quick-release -p fission-dir --bench throughput`

use fission_dir::diff::{default_samples, diff_prehir_hir_detailed};
use fission_dir::eval::{interpret_hir, interpret_prehir};
use fission_dir::formal::expr::{BinaryOp, BitExpr};
use fission_dir::formal::{
    AxiomProfile, Location, ProofObligation, classify, comparator_config, digest, export_challenge,
    lift, solution_with_proof,
};
use fission_dir::lower_sym;
use fission_dir::symbolic::{SymbolicOutcome, check_symbolic_equivalence};
use fission_dir::vector_tree::{evaluate_hir, evaluate_prehir};
use fission_dir::vector_value::{LaneOp, LanePredicate, VectorValue};
use fission_emulator::arch::{DefaultNan, NanPolicy};
use fission_emulator::softfloat::FpContext;
use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBinding, NirType};
use fission_midend_core::vector::{LaneType, VectorType};
use fission_midend_prehir::ir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
    hir_stmts_to_prehir_stmts,
};
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::ast::SymExpr;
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

fn scalar_pair() -> (PreHirFunction, HirFunction) {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let params: Vec<NirBinding> = vec![NirBinding {
        name: "x".into(),
        ty: i32_ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    }];
    let body = vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs: Box::new(HirExpr::Var("x".into())),
            rhs: Box::new(HirExpr::Const(1, i32_ty.clone())),
            ty: i32_ty.clone(),
        }),
        Default::default(),
    )];
    let pre = PreHirFunction {
        params: params
            .iter()
            .map(|b| PreHirBinding {
                name: b.name.clone(),
                ty: b.ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            })
            .collect(),
        return_type: i32_ty.clone(),
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("x".into())),
                rhs: Box::new(PreHirExpr::Const(1, i32_ty.clone())),
                ty: i32_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        params,
        return_type: i32_ty,
        body,
        ..Default::default()
    };
    (pre, hir)
}

fn scalar_pair_chain(terms: usize) -> (PreHirFunction, HirFunction) {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let params: Vec<NirBinding> = vec![NirBinding {
        name: "x".into(),
        ty: i32_ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    }];
    let mut hir_expr = HirExpr::Var("x".into());
    let mut pre_expr = PreHirExpr::Var("x".into());
    for _ in 0..terms {
        hir_expr = HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs: Box::new(hir_expr),
            rhs: Box::new(HirExpr::Const(1, i32_ty.clone())),
            ty: i32_ty.clone(),
        };
        pre_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(pre_expr),
            rhs: Box::new(PreHirExpr::Const(1, i32_ty.clone())),
            ty: i32_ty.clone(),
        };
    }
    let body = vec![HirStmt::Return(Some(hir_expr), Default::default())];
    let pre = PreHirFunction {
        params: params
            .iter()
            .map(|b| PreHirBinding {
                name: b.name.clone(),
                ty: b.ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            })
            .collect(),
        return_type: i32_ty.clone(),
        body: vec![PreHirStmt::Return(Some(pre_expr), Default::default())],
        ..Default::default()
    };
    let hir = HirFunction {
        params,
        return_type: i32_ty,
        body,
        ..Default::default()
    };
    (pre, hir)
}

fn vector_pair(shape: VectorType) -> (PreHirFunction, HirFunction) {
    let ty = NirType::Vector(shape);
    let params: Vec<NirBinding> = ["a", "b"]
        .into_iter()
        .map(|name| NirBinding {
            name: name.into(),
            ty: ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        })
        .collect();
    let body = vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs: Box::new(HirExpr::Var("a".into())),
            rhs: Box::new(HirExpr::Var("b".into())),
            ty: ty.clone(),
        }),
        Default::default(),
    )];
    let pre = PreHirFunction {
        params: params
            .iter()
            .map(|b| PreHirBinding {
                name: b.name.clone(),
                ty: b.ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            })
            .collect(),
        return_type: ty.clone(),
        body: hir_stmts_to_prehir_stmts(body.clone()),
        ..Default::default()
    };
    let hir = HirFunction {
        params,
        return_type: ty,
        body,
        ..Default::default()
    };
    (pre, hir)
}

fn formal_obligation() -> ProofObligation {
    use BinaryOp as B;
    let x = BitExpr::Input { index: 0, bits: 32 };
    ProofObligation {
        description: "x << 2 == x * 4".into(),
        input_bits: vec![32],
        lhs: BitExpr::binary(
            B::ShiftLeft,
            x.clone(),
            BitExpr::Constant { value: 2, bits: 32 },
            32,
        ),
        rhs: BitExpr::binary(B::Mul, x, BitExpr::Constant { value: 4, bits: 32 }, 32),
        artifact_digest: digest(b"dir_bench"),
    }
}

fn main() {
    let (pre_scalar, hir_scalar) = scalar_pair();
    let samples = default_samples(1);

    measure("interpret_hir_scalar_add", 20_000, || {
        black_box(interpret_hir(
            &hir_scalar.body,
            &hir_scalar.params,
            &hir_scalar.locals,
            black_box(&[41]),
        ))
        .ok();
    });

    measure("interpret_prehir_scalar_add", 20_000, || {
        black_box(interpret_prehir(
            &pre_scalar.body,
            &pre_scalar.params,
            &pre_scalar.locals,
            black_box(&[41]),
        ))
        .ok();
    });

    measure("diff_prehir_hir_detailed_7", 1_000, || {
        black_box(diff_prehir_hir_detailed(
            black_box(&pre_scalar),
            black_box(&hir_scalar),
            &samples,
        ));
    });

    let param_vars = vec![SymExpr::new_var("x", 32)];
    measure("lower_sym_prehir_add", 2_000, || {
        black_box(
            lower_sym::prehir::lower(
                black_box(&pre_scalar.body),
                &pre_scalar.params,
                &pre_scalar.locals,
                &param_vars,
            )
            .unwrap(),
        );
    });

    measure("symbolic_equivalence_add", 100, || {
        let outcome = check_symbolic_equivalence(black_box(&pre_scalar), black_box(&hir_scalar));
        assert!(matches!(outcome, SymbolicOutcome::Equivalent));
        black_box(outcome);
    });

    let shape = VectorType::new(LaneType::I32, 8).unwrap();
    let lane_bytes: Vec<u8> = (0..8u32)
        .flat_map(|i| (i * 7 + 3).rotate_left(i).to_le_bytes())
        .collect();
    let a = VectorValue::new(shape, lane_bytes.clone()).unwrap();
    let b = VectorValue::new(shape, (0..32u8).collect()).unwrap();
    let mut ctx = FpContext::default();

    measure("vector_value_binary_add", 20_000, || {
        let out = a
            .binary(
                black_box(&b),
                LaneOp::Add,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                &mut ctx,
            )
            .unwrap();
        black_box(out);
    });

    measure("vector_value_compare_less", 20_000, || {
        black_box(a.compare(black_box(&b), LanePredicate::SignedLess).unwrap());
    });

    let reverse: Vec<usize> = (0..shape.lanes()).rev().collect();
    measure("vector_value_shuffle_reverse", 20_000, || {
        black_box(a.shuffle(black_box(&reverse)).unwrap());
    });

    let (pre_vec, hir_vec) = vector_pair(shape);
    let vec_args = [a.clone(), b.clone()];
    measure("vector_tree_eval_hir_add", 20_000, || {
        black_box(evaluate_hir(black_box(&hir_vec), black_box(&vec_args), None).unwrap());
    });

    measure("vector_tree_eval_prehir_add", 20_000, || {
        black_box(evaluate_prehir(black_box(&pre_vec), black_box(&vec_args), None).unwrap());
    });

    let obligation = formal_obligation();
    let challenge = export_challenge(&obligation).unwrap();
    let proof = "  simp\n";

    measure("formal_lift_single_add", 10_000, || {
        let varnode = |offset: u64| Varnode {
            space_id: 2,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let output = varnode(0x40);
        let ops = [PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0x401000,
            output: Some(output.clone()),
            inputs: vec![varnode(0x10), varnode(0x18)],
            asm_mnemonic: None,
        }];
        black_box(lift(&ops, &[2], Location::of(&output)).unwrap());
    });

    measure("formal_export_challenge", 2_000, || {
        black_box(export_challenge(black_box(&obligation)).unwrap());
    });

    measure("formal_solution_with_proof", 5_000, || {
        black_box(solution_with_proof(black_box(&challenge), proof));
    });

    measure("formal_digest_4k", 500, || {
        let bytes = [0x5au8; 4096];
        black_box(digest(black_box(&bytes)));
    });

    measure("formal_comparator_config", 10_000, || {
        black_box(comparator_config(black_box(AxiomProfile::Strict)));
    });

    measure("formal_classify_proved", 20_000, || {
        black_box(classify(Some(0), black_box("Your solution is okay!\n")));
    });

    for &(lanes, iters) in &[(8u8, 20_000usize), (16, 15_000), (32, 10_000), (64, 5_000)] {
        let scaled_shape = VectorType::new(LaneType::I8, lanes).unwrap();
        let scaled_a = VectorValue::new(
            scaled_shape,
            (0..usize::from(lanes)).map(|i| (i * 7 + 3) as u8).collect(),
        )
        .unwrap();
        let scaled_b = VectorValue::new(
            scaled_shape,
            (0..usize::from(lanes)).map(|i| i as u8).collect(),
        )
        .unwrap();
        let mut scaled_ctx = FpContext::default();
        let name = format!("scaling_vector_lane_add_n{lanes}");
        measure(&name, iters, || {
            let out = scaled_a
                .binary(
                    black_box(&scaled_b),
                    LaneOp::Add,
                    NanPolicy::FirstOperand,
                    DefaultNan::Negative,
                    &mut scaled_ctx,
                )
                .unwrap();
            black_box(out);
        });
    }

    for &(lanes, iters) in &[(8u8, 10_000usize), (16, 8_000), (32, 5_000), (64, 3_000)] {
        let scaled_shape = VectorType::new(LaneType::I8, lanes).unwrap();
        let (_, scaled_hir) = vector_pair(scaled_shape);
        let scaled_a = VectorValue::new(
            scaled_shape,
            (0..usize::from(lanes)).map(|i| (i * 7 + 3) as u8).collect(),
        )
        .unwrap();
        let scaled_b = VectorValue::new(
            scaled_shape,
            (0..usize::from(lanes)).map(|i| i as u8).collect(),
        )
        .unwrap();
        let scaled_args = [scaled_a, scaled_b];
        let name = format!("scaling_vector_tree_eval_n{lanes}");
        measure(&name, iters, || {
            black_box(evaluate_hir(black_box(&scaled_hir), black_box(&scaled_args), None).unwrap());
        });
    }

    for &(terms, iters) in &[(1usize, 2_000usize), (8, 1_000), (32, 200)] {
        let (scaled_pre, _) = scalar_pair_chain(terms);
        let scaled_vars = vec![SymExpr::new_var("x", 32)];
        let name = format!("scaling_lower_sym_chain_n{terms}");
        measure(&name, iters, || {
            black_box(
                lower_sym::prehir::lower(
                    black_box(&scaled_pre.body),
                    &scaled_pre.params,
                    &scaled_pre.locals,
                    &scaled_vars,
                )
                .unwrap(),
            );
        });
    }

    measure_alloc("alloc_interpret_hir_scalar", 5_000, || {
        let _ = black_box(interpret_hir(
            &hir_scalar.body,
            &hir_scalar.params,
            &hir_scalar.locals,
            black_box(&[41]),
        ));
    });
    measure_alloc("alloc_diff_prehir_hir_7", 500, || {
        black_box(diff_prehir_hir_detailed(
            black_box(&pre_scalar),
            black_box(&hir_scalar),
            &samples,
        ));
    });
    measure_alloc("alloc_vector_tree_eval_hir_add", 5_000, || {
        black_box(evaluate_hir(black_box(&hir_vec), black_box(&vec_args), None).unwrap());
    });
    measure_alloc("alloc_formal_export_challenge", 500, || {
        black_box(export_challenge(black_box(&obligation)).unwrap());
    });
}
