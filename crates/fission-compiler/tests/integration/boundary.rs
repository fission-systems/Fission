//! Boundary, memory-fault, strict-provenance, and V0 memory validation tests
//! for `fission-compiler` (COMP-03).

use fission_compiler::{
    ArtifactKind, BlockId, Compiler, DEFAULT_STEP_BUDGET, DataLayout, EquivalenceVerdict,
    ExecOutcome, InterpreterBackend, MemoryModel, NativeBackend, ScalarType, SemanticBlock,
    SemanticContract, SemanticFunction, SemanticModule, SemanticOp, SemanticTerminator, Span,
    ValueId, compile_c_to_ir, execute_pcode, prove_equivalent_functions, validate_module,
};

#[test]
fn memory_faults_and_strict_provenance_are_reported_honestly() {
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
    let i32_ptr = ScalarType::I32.pointer_to().unwrap();
    let u8_ptr = ScalarType::U8.pointer_to().unwrap();
    let bad = SemanticModule {
        name: "bad_mem.c".to_string(),
        contract: SemanticContract::default(),
        structs: vec![],
        globals: vec![],
        signatures: vec![],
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

#[test]
fn rejects_invalid_structs_and_globals_explicitly() {
    let contract = SemanticContract::default();
    let cases = [
        (
            "unknown_field",
            "struct S { int x; }; int f(struct S *p) { return p->y; }",
            "C_UNKNOWN_FIELD",
        ),
        ("empty_struct", "struct S {};", "C_EMPTY_STRUCT"),
        ("void_field", "struct S { void x; };", "C_VOID_FIELD"),
        (
            "incomplete_field",
            "struct A; struct B { struct A a; };",
            "C_INCOMPLETE_STRUCT",
        ),
        ("non_const_global", "int g = 1 + 2;", "C_NON_CONST_INIT"),
        ("extern_init", "extern int g = 1;", "C_EXTERN_INIT"),
        ("dup_global", "int g = 1; int g = 2;", "C_DUP_GLOBAL"),
        (
            "struct_by_value_param",
            "struct S { int x; }; int f(struct S s) { return 0; }",
            "C_UNSUPPORTED_STRUCT_VALUE",
        ),
    ];
    for (label, src, expected) in cases {
        let err = compile_c_to_ir("bad.c", src, contract)
            .expect_err(&format!("{label} must fail explicitly"));
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected),
            "{label}: expected {expected}, got {err}"
        );
    }
}

#[test]
fn global_oob_and_v0_struct_global_errors_and_v3_unknown() {
    let contract = SemanticContract::default();
    let oob_src = "int g_arr[2] = {1, 2}; int f(void) { return g_arr[2]; }";
    let oob_out = Compiler::new()
        .compile_c("goob.c", oob_src, &InterpreterBackend)
        .expect("compile global oob");
    assert_eq!(
        execute_pcode(&oob_out.pcode, "f", &[], DEFAULT_STEP_BUDGET),
        ExecOutcome::Fault {
            reason: "out_of_bounds_memory_access".to_string(),
        }
    );

    let v3_ir = compile_c_to_ir("g.c", "int g = 5; int f(void) { return g; }", contract)
        .expect("compile global v3");
    let report = prove_equivalent_functions(&v3_ir.functions[0], &v3_ir.functions[0]);
    assert_eq!(report.verdict, EquivalenceVerdict::Unknown, "{report:?}");
    assert_eq!(report.reason.as_deref(), Some("lhs:unsupported_memory_op"));

    let bad = SemanticModule {
        name: "bad_sg.c".to_string(),
        contract,
        structs: vec![],
        globals: vec![],
        signatures: vec![],
        functions: vec![SemanticFunction {
            name: "bad_sg".to_string(),
            params: vec![],
            return_type: ScalarType::I32,
            entry: BlockId(0),
            blocks: vec![SemanticBlock {
                id: BlockId(0),
                ops: vec![
                    SemanticOp::StructAlloc {
                        dest: ValueId(0),
                        ptr_ty: ScalarType::struct_ptr(9),
                        struct_id: 9,
                        count: 0,
                    },
                    SemanticOp::GlobalAddr {
                        dest: ValueId(1),
                        ptr_ty: ScalarType::I32.pointer_to().unwrap(),
                        name: "missing".to_string(),
                    },
                    SemanticOp::FieldAddr {
                        dest: ValueId(2),
                        ptr_ty: ScalarType::I32.pointer_to().unwrap(),
                        base: ValueId(0),
                        byte_offset: 0,
                    },
                    SemanticOp::Const {
                        dest: ValueId(3),
                        ty: ScalarType::I32,
                        bits: 0,
                    },
                ],
                terminator: SemanticTerminator::Return {
                    value: Some(ValueId(3)),
                },
            }],
            span: Span::synthetic("bad_sg.c"),
        }],
    };
    let errs = validate_module(&bad).expect_err("bad struct/global ops must fail V0");
    for code in ["V0_BAD_ALLOC_COUNT", "V0_BAD_STRUCT_ID", "V0_BAD_GLOBAL"] {
        assert!(
            errs.iter().any(|e| e.code == code),
            "missing {code} in {errs:?}"
        );
    }
}

fn assert_rejected(source: &str, code: &str) {
    let err = compile_c_to_ir("bad.c", source, SemanticContract::default())
        .map(|_| ())
        .expect_err(source);
    assert!(
        err.diagnostics.iter().any(|d| d.code == code),
        "expected {code} for:\n{source}\ngot {err}"
    );
}

#[test]
fn switch_and_do_while_misuse_is_rejected_explicitly() {
    assert_rejected(
        "int f(int x) { case 1: return x; }",
        "C_CASE_OUTSIDE_SWITCH",
    );
    assert_rejected(
        "int f(int x) { switch (x) { case 0: if (x) { case 1: return 1; } } return 0; }",
        "C_CASE_OUTSIDE_SWITCH",
    );
    assert_rejected(
        "int f(int x) { switch (x) { case 1: break; case 1: break; } return 0; }",
        "C_DUP_CASE",
    );
    assert_rejected(
        "int f(int x) { switch (x) { default: break; default: break; } return 0; }",
        "C_DUP_DEFAULT",
    );
    assert_rejected(
        "int f(int x, int y) { switch (x) { case y: break; } return 0; }",
        "C_NON_CONST_CASE",
    );
    assert_rejected(
        "int f(int *p) { switch (p) { case 0: break; } return 0; }",
        "C_SWITCH_NOT_INTEGER",
    );
    assert_rejected(
        "int f(int x) { switch (x) { x = 1; case 0: break; } return x; }",
        "C_UNREACHABLE_STMT",
    );
    assert_rejected(
        "int f(int x) { switch (x) { case 0: int y = 1; return y; } return 0; }",
        "C_CASE_DECL",
    );
    assert_rejected(
        "int f(int x) { switch (x) { case 0: continue; } return 0; }",
        "C_STRAY_CONTINUE",
    );
    assert_rejected(
        "int f(int x) { switch (x) { case 0: return 1; } }",
        "C_MISSING_RETURN",
    );
    assert_rejected(
        "int f(int x) { do { x += 1; } return x; }",
        "C_EXPECTED_TOKEN",
    );
}

#[test]
fn sizeof_of_incomplete_types_is_rejected() {
    assert_rejected("int f(void) { return (int)sizeof(void); }", "C_SIZEOF_VOID");
    assert_rejected(
        "struct S; int f(void) { return (int)sizeof(struct S); }",
        "C_INCOMPLETE_STRUCT",
    );
}

#[test]
fn function_pointer_type_errors_are_rejected() {
    const ADD: &str = "int add(int a, int b) { return a + b; } ";
    let case = |body: &str| format!("{ADD}int f(int x) {{ {body} return x; }}");
    assert_rejected(&case("int (*p)(int) = add;"), "C_TYPE_MISMATCH");
    assert_rejected(
        &case("int (*p)(int, int) = add; p = p + 1;"),
        "C_BAD_PTR_OP",
    );
    assert_rejected(
        &case("int (*p)(int, int) = add; x = (int)p;"),
        "C_UNSUPPORTED_FNPTR_CAST",
    );
    assert_rejected(
        &case("int (*p)(int, int) = add; if (p < add) { x = 1; }"),
        "C_BAD_PTR_OP",
    );
    assert_rejected(&case("x(1);"), "C_NOT_CALLABLE");
    assert_rejected(
        &case("int (*p)(int, int) = add; x = p(1);"),
        "C_ARITY_MISMATCH",
    );
    assert_rejected(
        &case("int (*p)(int, int) = add; *p = add;"),
        "C_INVALID_LVALUE",
    );
}

#[test]
fn indirect_calls_through_bad_pointers_fault_instead_of_guessing() {
    let source = r#"
int one(int a) { return a; }
int two(int a, int b) { return a + b; }
int call_null(int x) { int (*f)(int) = NULL; return f(x); }
int call_retyped(int x) {
    int (*f)(int) = one;
    int (*g)(int, int) = two;
    *(uint64_t *)&f = *(uint64_t *)&g;
    return f(x);
}
int call_garbage(int x) {
    int (*f)(int) = one;
    *(uint64_t *)&f = 12345ull;
    return f(x);
}
"#;
    let out = Compiler::new()
        .compile_c("fp_fault.c", source, &InterpreterBackend)
        .expect("compile");
    for (name, reason) in [
        ("call_null", "null_function_pointer"),
        ("call_retyped", "indirect_call_signature_mismatch"),
        ("call_garbage", "unknown_call_target:0x3039"),
    ] {
        assert_eq!(
            execute_pcode(&out.pcode, name, &[1], DEFAULT_STEP_BUDGET),
            ExecOutcome::Fault {
                reason: reason.to_string()
            },
            "{name}"
        );
    }
}

#[test]
fn v0_validator_rejects_malformed_function_pointer_ir() {
    let source = "int one(int a) { return a; } \
                  int (*table[1])(int) = { one }; \
                  int f(int x) { int (*p)(int) = one; return p(x); }";
    let good = compile_c_to_ir("fp.c", source, SemanticContract::default()).expect("compile");
    validate_module(&good).expect("well-formed module");

    fn ops(module: &mut SemanticModule) -> &mut Vec<SemanticOp> {
        &mut module.functions[1].blocks[0].ops
    }
    let rejects = |code: &str, mutate: &dyn Fn(&mut SemanticModule)| {
        let mut bad = good.clone();
        mutate(&mut bad);
        let errs = validate_module(&bad).expect_err(code);
        assert!(
            errs.iter().any(|e| e.code == code),
            "missing {code}: {errs:?}"
        );
    };

    rejects("V0_BAD_FN_ADDR", &|m| {
        for op in ops(m) {
            if let SemanticOp::FuncAddr { name, .. } = op {
                *name = "missing".to_string();
            }
        }
    });
    rejects("V0_BAD_SIG", &|m| {
        for op in ops(m) {
            if let SemanticOp::CallIndirect { sig, .. } = op {
                *sig = 99;
            }
        }
    });
    rejects("V0_ARITY_MISMATCH", &|m| {
        for op in ops(m) {
            if let SemanticOp::CallIndirect { args, .. } = op {
                args.clear();
            }
        }
    });
    rejects("V0_BAD_FNPTR_CAST", &|m| {
        let (src, from) = ops(m)
            .iter()
            .find_map(|op| match op {
                SemanticOp::FuncAddr { dest, ptr_ty, .. } => Some((*dest, *ptr_ty)),
                _ => None,
            })
            .expect("function address");
        ops(m).push(SemanticOp::Cast {
            dest: ValueId(1000),
            from,
            to: ScalarType::I64,
            src,
        });
    });
    rejects("V0_BAD_GLOBAL", &|m| {
        m.globals[0].relocs[0].symbol = "missing".to_string();
    });
    rejects("V0_BAD_GLOBAL", &|m| m.globals[0].relocs[0].offset = 4);
}

/// Native emission reads its tables, not the SLEIGH specs: it works with no
/// spec tree and compiles no `.sla`.
#[test]
fn native_emission_loads_no_sleigh_spec() {
    const NAME: &str = "boundary::native_emission_loads_no_sleigh_spec";
    const CHILD: &str = "FISSION_NO_SPEC_CHILD";
    if std::env::var_os(CHILD).is_some() {
        for target in ["riscv64", "aarch64"] {
            Compiler::new()
                .emit(ArtifactKind::ObjectFile)
                .target(target)
                .compile_c(
                    "none.c",
                    "int twice(int x) { return x * 2; }",
                    &NativeBackend,
                )
                .unwrap_or_else(|error| panic!("{target}: {error}"));
        }
        return;
    }
    let cache = std::env::temp_dir().join(format!("fission-no-spec-{}", std::process::id()));
    std::fs::create_dir_all(&cache).expect("a cache directory");
    let child = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([NAME, "--exact", "--nocapture"])
        .env(CHILD, "1")
        .env("FISSION_SLEIGH_CACHE_DIR", &cache)
        .env("FISSION_SLEIGH_SPEC_DIR", "/nonexistent")
        .output()
        .expect("run the child");
    let written: Vec<_> = std::fs::read_dir(&cache)
        .expect("the cache directory")
        .collect();
    std::fs::remove_dir_all(&cache).expect("remove the cache directory");
    let output = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success(),
        "{output}{}",
        String::from_utf8_lossy(&child.stderr)
    );
    // A name that matched no test would succeed without compiling anything.
    assert!(output.contains("1 passed"), "{output}");
    assert!(written.is_empty(), "{written:?}");
}
