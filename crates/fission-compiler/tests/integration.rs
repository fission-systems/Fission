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
            "pointer",
            "int f(int *p) { return 0; }",
            "C_UNSUPPORTED_POINTER",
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
}
