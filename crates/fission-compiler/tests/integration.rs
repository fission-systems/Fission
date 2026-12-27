//! Public-API integration tests for `fission-compiler` (COMP-01).

use fission_compiler::{
    Compiler, DEFAULT_STEP_BUDGET, EquivalenceVerdict, ExecOutcome, InterpreterBackend,
    SemanticContract, compile_c_to_ir, execute_pcode, lower_module_to_pcode,
    prove_equivalent_functions,
};

#[test]
fn compiles_executes_and_validates_clamp_add() {
    let source = r#"
int clamp_add(int a, int b) {
    int s = a + b;
    if (s > 10) {
        return 10;
    }
    if (s < -10) {
        return -10;
    }
    return s;
}
"#;
    let out = Compiler::new()
        .compile_c("clamp.c", source, &InterpreterBackend)
        .expect("compile clamp_add");

    assert_eq!(out.pcode.functions.len(), 1);
    assert!(out.pcode.functions[0].pcode.validate().is_ok());

    for (a, b, expected) in [
        (0, 0, 0),
        (3, 4, 7),
        (12, 15, 10),
        (-12, -15, -10),
        (-3, 7, 4),
    ] {
        let got = execute_pcode(&out.pcode, "clamp_add", &[a, b], 50_000);
        assert_eq!(
            got,
            ExecOutcome::Value {
                value: (expected as i32 as u32) as u64,
                signed_value: expected,
            },
            "clamp_add({a}, {b})"
        );
    }
}

#[test]
fn executes_loops_and_recursive_functions() {
    let source = r#"
int sum_to(int n) {
    int acc = 0;
    for (int i = 1; i <= n; i += 1) {
        acc += i;
    }
    return acc;
}

int fact(int n) {
    if (n <= 1) {
        return 1;
    }
    return n * fact(n - 1);
}
"#;
    let out = Compiler::new()
        .compile_c("loops.c", source, &InterpreterBackend)
        .expect("compile loops");

    assert_eq!(
        execute_pcode(&out.pcode, "sum_to", &[10], 50_000),
        ExecOutcome::Value {
            value: 55,
            signed_value: 55
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "fact", &[6], 50_000),
        ExecOutcome::Value {
            value: 720,
            signed_value: 720
        }
    );
}

#[test]
fn handles_unsigned_vs_signed_division_and_narrowing() {
    let source = r#"
uint32_t udiv(uint32_t a, uint32_t b) {
    return a / b;
}

int32_t sdiv(int32_t a, int32_t b) {
    return a / b;
}

uint8_t low_byte(uint32_t x) {
    return (uint8_t)x;
}
"#;
    let out = Compiler::new()
        .compile_c("widths.c", source, &InterpreterBackend)
        .expect("compile widths");

    assert_eq!(
        execute_pcode(&out.pcode, "udiv", &[0xFFFF_FFFE, 2], 50_000),
        ExecOutcome::Value {
            value: 0x7FFF_FFFF,
            signed_value: 0x7FFF_FFFF
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sdiv", &[-10, 3], 50_000),
        ExecOutcome::Value {
            value: (-3i32 as u32) as u64,
            signed_value: -3
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "low_byte", &[0x1234_56AB], 50_000),
        ExecOutcome::Value {
            value: 0xAB,
            signed_value: 0xAB
        }
    );
}

#[test]
fn v3_solver_proves_mul5_equiv_and_catches_tampered_clamp() {
    let contract = SemanticContract::default();
    let mul5 = compile_c_to_ir(
        "a.c",
        "uint64_t f(uint64_t x) { return x * 5ull; }",
        contract,
    )
    .expect("mul5");
    let lea_form = compile_c_to_ir(
        "b.c",
        "uint64_t g(uint64_t x) { return x + (x << 2ull); }",
        contract,
    )
    .expect("lea_form");

    let proved = prove_equivalent_functions(&mul5.functions[0], &lea_form.functions[0]);
    assert_eq!(proved.verdict, EquivalenceVerdict::Equivalent, "{proved:?}");

    let clamp10 = compile_c_to_ir(
        "c1.c",
        "int c(int a, int b) { int s = a + b; return s > 10 ? 10 : s; }",
        contract,
    )
    .expect("clamp10");
    let clamp20 = compile_c_to_ir(
        "c2.c",
        "int c(int a, int b) { int s = a + b; return s > 20 ? 20 : s; }",
        contract,
    )
    .expect("clamp20");
    let diverged = prove_equivalent_functions(&clamp10.functions[0], &clamp20.functions[0]);
    assert_eq!(
        diverged.verdict,
        EquivalenceVerdict::Diverged,
        "{diverged:?}"
    );
    assert_eq!(diverged.counterexample.len(), 2, "{diverged:?}");
    let a = diverged.counterexample["a"] as i32 as i64;
    let b = diverged.counterexample["b"] as i32 as i64;
    let p10 = lower_module_to_pcode(&clamp10).expect("lower clamp10");
    let p20 = lower_module_to_pcode(&clamp20).expect("lower clamp20");
    let v10 = execute_pcode(&p10, "c", &[a, b], 50_000);
    let v20 = execute_pcode(&p20, "c", &[a, b], 50_000);
    assert_ne!(
        v10, v20,
        "solver counterexample ({a}, {b}) must separate clamp10 and clamp20"
    );

    // Loops must stay Unknown, never falsely proved Equivalent.
    let loop_fn = compile_c_to_ir(
        "l.c",
        "int s(int n) { int r = 0; while (n > 0) { r += n; n -= 1; } return r; }",
        contract,
    )
    .expect("loop");
    let unk = prove_equivalent_functions(&loop_fn.functions[0], &loop_fn.functions[0]);
    assert_eq!(unk.verdict, EquivalenceVerdict::Unknown);
}

#[test]
fn rejects_unsupported_constructs_and_ambiguous_bool_casts() {
    let contract = SemanticContract::default();

    for (label, src, expected_code) in [
        (
            "preproc",
            "#include <stdio.h>\nint f(void){return 0;}",
            "C_UNSUPPORTED_PREPROC",
        ),
        (
            "deref_void",
            "int f(void *p) { return *p; }",
            "C_DEREF_VOID_PTR",
        ),
        (
            "bad_array_zero",
            "int f(void) { int a[0]; return 0; }",
            "C_BAD_ARRAY_SIZE",
        ),
        (
            "too_many_init",
            "int f(void) { int a[2] = {1, 2, 3}; return a[0]; }",
            "C_TOO_MANY_INITIALIZERS",
        ),
        (
            "void_ptr_arith",
            "void *f(void *p) { return p + 1; }",
            "C_VOID_PTR_ARITH",
        ),
        (
            "bad_ptr_mul",
            "int f(int *p) { return p * 2; }",
            "C_BAD_PTR_OP",
        ),
        (
            "incompatible_ptr",
            "int f(uint8_t *p) { int *q = p; return 0; }",
            "C_TYPE_MISMATCH",
        ),
        (
            "non_zero_int_to_ptr",
            "int *f(void) { int *p = 5; return p; }",
            "C_TYPE_MISMATCH",
        ),
        (
            "not_pointer",
            "int f(int x) { return *x; }",
            "C_NOT_POINTER",
        ),
        (
            "not_indexable",
            "int f(int x) { return x[0]; }",
            "C_NOT_INDEXABLE",
        ),
        (
            "float",
            "int f(void) { return 1.5; }",
            "C_UNSUPPORTED_FLOAT",
        ),
        (
            "bool_cast",
            "bool f(int x) { return (bool)x; }",
            "C_AMBIGUOUS_BOOL_CAST",
        ),
        (
            "unknown_var",
            "int f(void) { return nope; }",
            "C_UNKNOWN_VAR",
        ),
        (
            "unknown_call",
            "int f(void) { return missing(1); }",
            "C_UNKNOWN_CALLEE",
        ),
    ] {
        let err = compile_c_to_ir("bad.c", src, contract)
            .expect_err(&format!("{label} must fail explicitly"));
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected_code),
            "{label}: expected {expected_code}, got {err}"
        );
    }
}

#[test]
fn compilation_output_is_deterministic() {
    let src = "int add(int a, int b) { return a + b; }\n";
    let a = Compiler::new()
        .compile_c("det.c", src, &InterpreterBackend)
        .expect("a");
    let b = Compiler::new()
        .compile_c("det.c", src, &InterpreterBackend)
        .expect("b");
    assert_eq!(a.artifact.bytes, b.artifact.bytes);
}

#[test]
fn divide_by_zero_faults_explicitly() {
    let ir = compile_c_to_ir(
        "dz.c",
        "int d(int a, int b) { return a / b; }",
        SemanticContract::default(),
    )
    .expect("ir");
    let lowered = lower_module_to_pcode(&ir).expect("lower");
    assert_eq!(
        execute_pcode(&lowered, "d", &[10, 0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Fault {
            reason: "divide_by_zero".to_string()
        }
    );
    assert_eq!(
        execute_pcode(&lowered, "d", &[i32::MIN as i64, -1], DEFAULT_STEP_BUDGET),
        ExecOutcome::Fault {
            reason: "signed_div_overflow".to_string()
        }
    );
}

#[test]
fn short_circuit_logical_and_ternary_skip_faulting_branches() {
    let source = r#"
int sc_and(int x) {
    return (x != 0 && 10 / x > 1) ? 1 : 0;
}
int sc_or(int x) {
    return (x == 0 || 10 / x > 1) ? 1 : 0;
}
int sc_ternary(int x) {
    return x == 0 ? 0 : 10 / x;
}
int sc_nested(int x, int y) {
    return (x != 0 && y != 0) ? (x / y) : -1;
}
"#;
    let out = Compiler::new()
        .compile_c("sc.c", source, &InterpreterBackend)
        .expect("compile short-circuit");

    assert_eq!(
        execute_pcode(&out.pcode, "sc_and", &[0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 0,
            signed_value: 0
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_and", &[2], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 1,
            signed_value: 1
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_and", &[10], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 0,
            signed_value: 0
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_or", &[0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 1,
            signed_value: 1
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_or", &[10], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 0,
            signed_value: 0
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_ternary", &[0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 0,
            signed_value: 0
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_ternary", &[2], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 5,
            signed_value: 5
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "sc_nested", &[10, 0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: (-1i32 as u32) as u64,
            signed_value: -1
        }
    );
}

#[test]
fn v3_solver_checks_fault_definedness_and_masked_shifts() {
    let contract = SemanticContract::default();

    // Unguarded x / x diverges from constant 1 at x == 0 (fault vs defined).
    let div_self = compile_c_to_ir("d1.c", "uint32_t f(uint32_t x) { return x / x; }", contract)
        .expect("div_self");
    let const_one = compile_c_to_ir("d2.c", "uint32_t g(uint32_t x) { return 1u; }", contract)
        .expect("const_one");
    let bad = prove_equivalent_functions(&div_self.functions[0], &const_one.functions[0]);
    assert_eq!(bad.verdict, EquivalenceVerdict::Diverged, "{bad:?}");
    assert_eq!(bad.counterexample.get("x"), Some(&0), "{bad:?}");

    // Guarded `x == 0 ? 1 : x / x` IS equivalent to constant 1 (no fault path).
    let guarded = compile_c_to_ir(
        "d3.c",
        "uint32_t f(uint32_t x) { return x == 0u ? 1u : x / x; }",
        contract,
    )
    .expect("guarded");
    let ok = prove_equivalent_functions(&guarded.functions[0], &const_one.functions[0]);
    assert_eq!(ok.verdict, EquivalenceVerdict::Equivalent, "{ok:?}");

    // Shift masking agreement: `1u << 32u == 1u` in SMT AND P-code interpreter.
    let shift32 = compile_c_to_ir(
        "s1.c",
        "uint32_t f(uint32_t x) { return 1u << 32u; }",
        contract,
    )
    .expect("shift32");
    let shift_eq = prove_equivalent_functions(&shift32.functions[0], &const_one.functions[0]);
    assert_eq!(
        shift_eq.verdict,
        EquivalenceVerdict::Equivalent,
        "{shift_eq:?}"
    );

    let pcode_shift = lower_module_to_pcode(&shift32).expect("lower shift32");
    assert_eq!(
        execute_pcode(&pcode_shift, "f", &[0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 1,
            signed_value: 1
        }
    );
}

#[test]
fn v0_definite_assignment_accepts_both_arms_and_rejects_one_arm() {
    use fission_compiler::{
        BlockId, ScalarType, SemanticBlock, SemanticFunction, SemanticModule, SemanticOp,
        SemanticParam, SemanticTerminator, Span, ValueId, validate_module,
    };

    // Negative control: `v1` defined only on `then` branch (bb1), returned in `merge` (bb3).
    let one_arm = SemanticFunction {
        name: "one_arm".to_string(),
        params: vec![SemanticParam {
            name: "c".to_string(),
            ty: ScalarType::Bool,
            value: ValueId(0),
        }],
        return_type: ScalarType::I32,
        entry: BlockId(0),
        blocks: vec![
            SemanticBlock {
                id: BlockId(0),
                ops: vec![],
                terminator: SemanticTerminator::Branch {
                    cond: ValueId(0),
                    then_block: BlockId(1),
                    else_block: BlockId(2),
                },
            },
            SemanticBlock {
                id: BlockId(1),
                ops: vec![SemanticOp::Const {
                    dest: ValueId(1),
                    ty: ScalarType::I32,
                    bits: 7,
                }],
                terminator: SemanticTerminator::Jump { target: BlockId(3) },
            },
            SemanticBlock {
                id: BlockId(2),
                ops: vec![],
                terminator: SemanticTerminator::Jump { target: BlockId(3) },
            },
            SemanticBlock {
                id: BlockId(3),
                ops: vec![],
                terminator: SemanticTerminator::Return {
                    value: Some(ValueId(1)),
                },
            },
        ],
        span: Span::synthetic("da.c"),
    };
    let bad_mod = SemanticModule {
        name: "da.c".to_string(),
        contract: SemanticContract::default(),
        functions: vec![one_arm.clone()],
    };
    let errs = validate_module(&bad_mod).expect_err("one-arm init must fail V0");
    assert!(
        errs.iter()
            .any(|e| e.code == "V0_USE_NOT_DEFINITELY_ASSIGNED"),
        "{errs:?}"
    );

    // Positive control: `v1` defined on BOTH incoming arms before returning in `merge`.
    let mut both_arms = one_arm;
    both_arms.name = "both_arms".to_string();
    both_arms.blocks[2].ops.push(SemanticOp::Const {
        dest: ValueId(1),
        ty: ScalarType::I32,
        bits: 9,
    });
    let ok_mod = SemanticModule {
        name: "da.c".to_string(),
        contract: SemanticContract::default(),
        functions: vec![both_arms],
    };
    assert!(
        validate_module(&ok_mod).is_ok(),
        "both-arms definite assignment must pass V0"
    );
}

#[test]
fn c_frontend_rejects_uninitialized_reads_and_accepts_both_branch_init() {
    let contract = SemanticContract::default();

    // Direct uninitialized read fails V0 definite-assignment.
    let direct_err = compile_c_to_ir("u1.c", "int f(void) { int x; return x; }", contract)
        .expect_err("direct uninit read must fail");
    assert!(
        direct_err
            .diagnostics
            .iter()
            .any(|d| d.code == "V0_USE_NOT_DEFINITELY_ASSIGNED"),
        "{direct_err}"
    );

    // One-branch initialization fails V0 definite-assignment.
    let partial_err = compile_c_to_ir(
        "u2.c",
        "int f(int c) { int x; if (c) { x = 1; } return x; }",
        contract,
    )
    .expect_err("partial branch init must fail");
    assert!(
        partial_err
            .diagnostics
            .iter()
            .any(|d| d.code == "V0_USE_NOT_DEFINITELY_ASSIGNED"),
        "{partial_err}"
    );

    // Both-branch initialization compiles and executes cleanly.
    let out = Compiler::new()
        .compile_c(
            "u3.c",
            "int f(int c) { int x; if (c) { x = 11; } else { x = 22; } return x; }",
            &InterpreterBackend,
        )
        .expect("both-branch init must succeed");
    assert_eq!(
        execute_pcode(&out.pcode, "f", &[1], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 11,
            signed_value: 11
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "f", &[0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 22,
            signed_value: 22
        }
    );
}

#[test]
fn v0_validator_rejects_non_byte_aligned_integer_width() {
    use fission_compiler::{
        BlockId, ScalarType, SemanticBlock, SemanticFunction, SemanticModule, SemanticOp,
        SemanticTerminator, Span, ValueId, validate_module,
    };

    let func = SemanticFunction {
        name: "odd_width".to_string(),
        params: vec![],
        return_type: ScalarType::Int {
            bits: 12,
            signed: false,
        },
        entry: BlockId(0),
        blocks: vec![SemanticBlock {
            id: BlockId(0),
            ops: vec![SemanticOp::Const {
                dest: ValueId(0),
                ty: ScalarType::Int {
                    bits: 12,
                    signed: false,
                },
                bits: 5,
            }],
            terminator: SemanticTerminator::Return {
                value: Some(ValueId(0)),
            },
        }],
        span: Span::synthetic("w.c"),
    };
    let module = SemanticModule {
        name: "w.c".to_string(),
        contract: SemanticContract::default(),
        functions: vec![func],
    };
    let errs = validate_module(&module).expect_err("12-bit integer must fail V0");
    assert!(errs.iter().any(|e| e.code == "V0_BAD_WIDTH"), "{errs:?}");
}

#[test]
fn pointers_arrays_and_recursive_frames_execute_correctly() {
    let source = r#"
void swap(int *a, int *b) {
    int tmp = *a;
    *a = *b;
    *b = tmp;
}

int test_swap(int x, int y) {
    swap(&x, &y);
    return x * 10 + y;
}

int ptr_to_ptr(int x) {
    int v = x;
    int *p = &v;
    int **pp = &p;
    **pp = x + 7;
    return v;
}

int sum_arr(int arr[], int n) {
    int acc = 0;
    for (int i = 0; i < n; i += 1) {
        acc += arr[i];
    }
    return acc;
}

int test_arrays(int base) {
    int a[4] = {base, base + 1, base + 2,};
    a[3] += 100;
    int *p = &a[1];
    *p = 20;
    int *end = a + 4;
    int span = (int)(end - p);
    return sum_arr(a, 4) + span;
}

int ptr_cmp_and_null(int flag) {
    int v = 42;
    int *p = flag ? &v : NULL;
    if (p == 0) {
        return -1;
    }
    return *p;
}

int rec_frame_isolation(int n) {
    int local[2] = {n, n * 2};
    if (n <= 0) {
        return local[0] + local[1];
    }
    int sub = rec_frame_isolation(n - 1);
    return sub + local[0] + local[1];
}
"#;
    let out = Compiler::new()
        .compile_c("mem.c", source, &InterpreterBackend)
        .expect("compile pointers and arrays");

    for func in &out.pcode.functions {
        assert!(
            func.pcode.validate().is_ok(),
            "invalid pcode for {}",
            func.name
        );
    }

    assert_eq!(
        execute_pcode(&out.pcode, "test_swap", &[3, 8], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 83,
            signed_value: 83
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "ptr_to_ptr", &[35], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 42,
            signed_value: 42
        }
    );
    // a = {5, 20, 7, 100}, sum = 132, span = (a+4) - (a+1) = 3 => 135
    assert_eq!(
        execute_pcode(&out.pcode, "test_arrays", &[5], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 135,
            signed_value: 135
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "ptr_cmp_and_null", &[1], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 42,
            signed_value: 42
        }
    );
    assert_eq!(
        execute_pcode(&out.pcode, "ptr_cmp_and_null", &[0], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: (-1i32 as u32) as u64,
            signed_value: -1
        }
    );
    // sum_{k=0..=4} (k + 2k) = 3 * 10 = 30
    assert_eq!(
        execute_pcode(&out.pcode, "rec_frame_isolation", &[4], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 30,
            signed_value: 30
        }
    );
}

#[test]
fn memory_faults_and_strict_provenance_are_reported_honestly() {
    use fission_compiler::{DataLayout, MemoryModel};

    let cases = [
        (
            "null_read",
            "int f(void) { int *p = NULL; return *p; }",
            "null_dereference",
        ),
        (
            "null_write",
            "int f(void) { int *p = 0; *p = 5; return 0; }",
            "null_dereference",
        ),
        (
            "oob_high",
            "int f(void) { int a[3] = {1, 2, 3}; return a[3]; }",
            "out_of_bounds_memory_access",
        ),
        (
            "oob_low",
            "int f(void) { int a[3] = {1, 2, 3}; return a[-1]; }",
            "out_of_bounds_memory_access",
        ),
        (
            "uninit_elem",
            "int f(void) { int a[3]; a[0] = 7; return a[1]; }",
            "uninitialized_memory_read",
        ),
        (
            "use_after_return",
            "int *leak(void) { int x = 9; return &x; } int f(void) { int *p = leak(); return *p; }",
            "use_after_return",
        ),
    ];

    for (label, src, expected_reason) in cases {
        let out = Compiler::new()
            .compile_c("fault.c", src, &InterpreterBackend)
            .expect(label);
        assert_eq!(
            execute_pcode(&out.pcode, "f", &[], DEFAULT_STEP_BUDGET),
            ExecOutcome::Fault {
                reason: expected_reason.to_string(),
            },
            "{label}"
        );
    }

    // StrictProvenance rejects forged integer-to-pointer dereference even when
    // the integer numerically equals a live stack address.
    let prov_contract = SemanticContract {
        memory_model: MemoryModel::StrictProvenance,
        ..SemanticContract::default()
    };
    let forge_src = r#"
int f(void) {
    int x = 123;
    uint64_t addr = (uint64_t)&x;
    int *forged = (int *)addr;
    return *forged;
}
"#;
    let forged = Compiler::new()
        .contract(prov_contract)
        .compile_c("prov.c", forge_src, &InterpreterBackend)
        .expect("compile strict provenance test");
    assert_eq!(
        execute_pcode(&forged.pcode, "f", &[], DEFAULT_STEP_BUDGET),
        ExecOutcome::Fault {
            reason: "provenance_violation".to_string(),
        }
    );

    // Legitimate pointer-to-pointer indirection MUST still work under StrictProvenance.
    let ok_pp = Compiler::new()
        .contract(prov_contract)
        .compile_c(
            "ok_pp.c",
            "int f(void) { int x = 10; int *p = &x; int **pp = &p; **pp = 77; return x; }",
            &InterpreterBackend,
        )
        .expect("compile strict provenance pp");
    assert_eq!(
        execute_pcode(&ok_pp.pcode, "f", &[], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 77,
            signed_value: 77
        }
    );

    // Endianness check via byte view of a 32-bit integer.
    let endian_src = r#"
uint8_t first_byte(void) {
    uint32_t v = 0x11223344u;
    uint8_t *bp = (uint8_t *)&v;
    return *bp;
}
"#;
    let le = Compiler::new()
        .compile_c("le.c", endian_src, &InterpreterBackend)
        .expect("le");
    let be = Compiler::new()
        .contract(SemanticContract {
            target_layout: DataLayout {
                pointer_bytes: 8,
                big_endian: true,
            },
            ..SemanticContract::default()
        })
        .compile_c("be.c", endian_src, &InterpreterBackend)
        .expect("be");
    assert_eq!(
        execute_pcode(&le.pcode, "first_byte", &[], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 0x44,
            signed_value: 0x44
        }
    );
    assert_eq!(
        execute_pcode(&be.pcode, "first_byte", &[], DEFAULT_STEP_BUDGET),
        ExecOutcome::Value {
            value: 0x11,
            signed_value: 0x11
        }
    );
}

#[test]
fn v3_solver_returns_unknown_for_memory_and_pointer_functions() {
    let contract = SemanticContract::default();
    let mem_ir = compile_c_to_ir(
        "m.c",
        "int f(int x) { int a[2] = {x, 1}; return a[0] + a[1]; }",
        contract,
    )
    .expect("mem_ir");
    let report = prove_equivalent_functions(&mem_ir.functions[0], &mem_ir.functions[0]);
    assert_eq!(report.verdict, EquivalenceVerdict::Unknown, "{report:?}");
    assert_eq!(
        report.reason.as_deref(),
        Some("lhs:unsupported_memory_op"),
        "{report:?}"
    );

    let ptr_sig_ir = compile_c_to_ir("p.c", "int f(int *p) { return *p; }", contract).expect("ir");
    let ptr_report = prove_equivalent_functions(&ptr_sig_ir.functions[0], &ptr_sig_ir.functions[0]);
    assert_eq!(
        ptr_report.verdict,
        EquivalenceVerdict::Unknown,
        "{ptr_report:?}"
    );
    assert_eq!(
        ptr_report.reason.as_deref(),
        Some("pointer_signature_unsupported"),
        "{ptr_report:?}"
    );
}

#[test]
fn v0_validator_rejects_malformed_memory_ops() {
    use fission_compiler::{
        BlockId, ScalarType, SemanticBlock, SemanticFunction, SemanticModule, SemanticOp,
        SemanticTerminator, Span, ValueId, validate_module,
    };

    let i32_ptr = ScalarType::I32.pointer_to().unwrap();
    let u8_ptr = ScalarType::U8.pointer_to().unwrap();
    let bad = SemanticModule {
        name: "bad_mem.c".to_string(),
        contract: SemanticContract::default(),
        functions: vec![SemanticFunction {
            name: "bad_mem".to_string(),
            params: vec![],
            return_type: ScalarType::I32,
            entry: BlockId(0),
            blocks: vec![SemanticBlock {
                id: BlockId(0),
                ops: vec![
                    SemanticOp::StackAlloc {
                        dest: ValueId(0),
                        ptr_ty: i32_ptr,
                        elem_ty: ScalarType::I32,
                        count: 0,
                    },
                    SemanticOp::StackAlloc {
                        dest: ValueId(1),
                        ptr_ty: u8_ptr,
                        elem_ty: ScalarType::I32,
                        count: 2,
                    },
                    SemanticOp::Const {
                        dest: ValueId(2),
                        ty: ScalarType::I32,
                        bits: 1,
                    },
                    SemanticOp::PtrAdd {
                        dest: ValueId(3),
                        ptr_ty: i32_ptr,
                        base: ValueId(0),
                        index: ValueId(2),
                        stride_bytes: 0,
                    },
                    SemanticOp::Load {
                        dest: ValueId(4),
                        ty: ScalarType::U8,
                        addr: ValueId(0),
                    },
                    SemanticOp::Store {
                        ty: ScalarType::I32,
                        addr: ValueId(1),
                        value: ValueId(2),
                    },
                ],
                terminator: SemanticTerminator::Return {
                    value: Some(ValueId(2)),
                },
            }],
            span: Span::synthetic("bad_mem.c"),
        }],
    };

    let errs = validate_module(&bad).expect_err("malformed memory ops must fail V0");
    for code in [
        "V0_BAD_ALLOC_COUNT",
        "V0_BAD_ALLOC_TYPE",
        "V0_BAD_PTR_ARITH",
        "V0_BAD_LOAD",
        "V0_BAD_STORE",
    ] {
        assert!(
            errs.iter().any(|e| e.code == code),
            "missing {code} in {errs:?}"
        );
    }
}
