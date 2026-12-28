//! COMP-02 differential oracle tests: compares
//! 1. Backend C (`fission-compiler` → `PcodeFunction` → `execute_pcode`)
//! 2. Backend A (`fission-compiler` → `LlvmIrBackend` → external `clang`)
//! 3. External reference compiler (`clang`/`gcc` on the original C source)
//!
//! Skips external-toolchain assertions gracefully when `clang` is not present.

use std::process::Command;

use fission_compiler::{
    ArtifactKind, Compiler, DEFAULT_STEP_BUDGET, ExecOutcome, IntegerModel, InterpreterBackend,
    LlvmIrBackend, OptLevel, SemanticContract, compile_c_to_ir, emit_llvm_ir, execute_pcode,
    find_clang,
};

const CORPUS: &str = r#"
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

int sum_to(int n) {
    int acc = 0;
    for (int i = 1; i <= n; i += 1) {
        acc += i;
    }
    return acc;
}

int countdown(int n) {
    int acc = 0;
    while (n > 0) {
        acc += n;
        n -= 1;
    }
    return acc;
}

int fact(int n) {
    if (n <= 1) {
        return 1;
    }
    return n * fact(n - 1);
}

int abs_val(int x) {
    return x < 0 ? -x : x;
}

int helper_dbl(int x) {
    return x + x;
}

int compose_calls(int a, int b) {
    return helper_dbl(a) + clamp_add(a, b);
}

int bitwise_mix(int a, int b) {
    int x = (a ^ b) & 255;
    int y = (a | b) << (b & 3);
    int z = (a >> 2) + (~b);
    return x + y + z;
}

int sdiv_mod(int a, int b) {
    if (b == 0) {
        return 0;
    }
    return (a / b) * 10 + (a % b);
}
"#;

const UNSIGNED_CORPUS: &str = r#"
uint32_t udiv_u32(uint32_t a, uint32_t b) {
    if (b == 0u) {
        return 0u;
    }
    return a / b;
}

uint32_t urem_u32(uint32_t a, uint32_t b) {
    if (b == 0u) {
        return 0u;
    }
    return a % b;
}

uint64_t mul5_equiv(uint64_t x) {
    return x * 5ull;
}

uint32_t logical_mix(int32_t a, int32_t b) {
    bool c = (a > 0) && (b < 10);
    return c ? 1u : 0u;
}
"#;

#[test]
fn llvm_ir_text_is_deterministic_and_rejects_trapping_int_model() {
    let a = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("c.c", CORPUS, &LlvmIrBackend)
        .expect("emit llvm ir");
    let b = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("c.c", CORPUS, &LlvmIrBackend)
        .expect("emit llvm ir");
    assert_eq!(a.artifact.bytes, b.artifact.bytes);
    let text = String::from_utf8(a.artifact.bytes).expect("utf8 llvm ir");
    assert!(text.contains("define i32 @clamp_add("));
    assert!(text.contains("define i32 @fact("));

    let trapping = SemanticContract {
        integer_model: IntegerModel::Trapping,
        ..SemanticContract::default()
    };
    let ir = compile_c_to_ir("trap.c", "int f(int x) { return x + 1; }", trapping).expect("ir");
    let err = emit_llvm_ir(&ir, &Default::default())
        .expect_err("trapping model must be rejected explicitly");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "LLVM_UNSUPPORTED_INT_MODEL"),
        "{err}"
    );
}

#[test]
fn llvm_ir_backend_compiles_object_and_matches_pcode_and_clang_oracle() {
    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang differential test: clang not found");
        return;
    };

    // 1. Emit object file via Backend A at O0 and O2.
    for opt in [OptLevel::O0, OptLevel::O2] {
        let obj = Compiler::new()
            .emit(ArtifactKind::ObjectFile)
            .optimization(opt)
            .compile_c("corpus.c", CORPUS, &LlvmIrBackend)
            .expect("compile corpus to object via clang");
        assert!(obj.artifact.bytes.len() > 64, "empty object file");
    }

    // 2. Three-way execution agreement: P-code interpreter == LLVM IR binary == clang C binary.
    let ir_out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("corpus.c", CORPUS, &LlvmIrBackend)
        .expect("emit corpus llvm ir");
    let pcode_out = Compiler::new()
        .compile_c("corpus.c", CORPUS, &InterpreterBackend)
        .expect("compile corpus pcode");
    let u_ir_out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("u.c", UNSIGNED_CORPUS, &LlvmIrBackend)
        .expect("emit unsigned llvm ir");
    let u_pcode_out = Compiler::new()
        .compile_c("u.c", UNSIGNED_CORPUS, &InterpreterBackend)
        .expect("compile unsigned pcode");

    let harness = r#"
#include <stdint.h>
#include <stdio.h>
int clamp_add(int, int);
int sum_to(int);
int countdown(int);
int fact(int);
int abs_val(int);
int compose_calls(int, int);
int bitwise_mix(int, int);
int sdiv_mod(int, int);
uint32_t udiv_u32(uint32_t, uint32_t);
uint32_t urem_u32(uint32_t, uint32_t);
uint64_t mul5_equiv(uint64_t);
uint32_t logical_mix(int32_t, int32_t);

int main(void) {
    printf("%d\n", clamp_add(0, 0));
    printf("%d\n", clamp_add(12, 15));
    printf("%d\n", clamp_add(-12, -15));
    printf("%d\n", clamp_add(-3, 7));
    printf("%d\n", sum_to(0));
    printf("%d\n", sum_to(10));
    printf("%d\n", countdown(7));
    printf("%d\n", fact(0));
    printf("%d\n", fact(6));
    printf("%d\n", abs_val(-42));
    printf("%d\n", abs_val(17));
    printf("%d\n", compose_calls(5, 8));
    printf("%d\n", bitwise_mix(123, 45));
    printf("%d\n", bitwise_mix(-77, 13));
    printf("%d\n", sdiv_mod(-17, 5));
    printf("%d\n", sdiv_mod(17, 0));
    printf("%u\n", udiv_u32(0xFFFFFFFEu, 2u));
    printf("%u\n", urem_u32(0xFFFFFFFDu, 10u));
    printf("%llu\n", (unsigned long long)mul5_equiv(123456789ull));
    printf("%u\n", logical_mix(3, 5));
    printf("%u\n", logical_mix(-1, 5));
    return 0;
}
"#;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("fission-comp-diff-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");

    let ll_path = dir.join("corpus.ll");
    let ull_path = dir.join("u.ll");
    let c_path = dir.join("ref.c");
    let main_path = dir.join("main.c");
    let llvm_bin = dir.join("from_llvm");
    let ref_bin = dir.join("from_ref");

    std::fs::write(&ll_path, &ir_out.artifact.bytes).expect("write ll");
    std::fs::write(&ull_path, &u_ir_out.artifact.bytes).expect("write ull");
    std::fs::write(
        &c_path,
        format!("#include <stdint.h>\n#include <stdbool.h>\n{CORPUS}\n{UNSIGNED_CORPUS}\n"),
    )
    .expect("write ref.c");
    std::fs::write(&main_path, harness).expect("write main.c");

    let build_llvm = Command::new(&clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll_path)
        .arg(&ull_path)
        .arg(&main_path)
        .arg("-o")
        .arg(&llvm_bin)
        .output()
        .expect("run clang on llvm ir");
    assert!(
        build_llvm.status.success(),
        "clang llvm build failed: {}",
        String::from_utf8_lossy(&build_llvm.stderr)
    );

    let build_ref = Command::new(&clang)
        .args(["-O2"])
        .arg(&c_path)
        .arg(&main_path)
        .arg("-o")
        .arg(&ref_bin)
        .output()
        .expect("run clang on ref C");
    assert!(
        build_ref.status.success(),
        "clang ref build failed: {}",
        String::from_utf8_lossy(&build_ref.stderr)
    );

    let llvm_stdout = String::from_utf8(
        Command::new(&llvm_bin)
            .output()
            .expect("run llvm_bin")
            .stdout,
    )
    .expect("utf8");
    let ref_stdout =
        String::from_utf8(Command::new(&ref_bin).output().expect("run ref_bin").stdout)
            .expect("utf8");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        llvm_stdout, ref_stdout,
        "LLVM IR backend diverged from clang C oracle"
    );

    // Compare every single line against Backend C (P-code interpreter).
    let expected: Vec<String> = vec![
        i32_val(&pcode_out.pcode, "clamp_add", &[0, 0]),
        i32_val(&pcode_out.pcode, "clamp_add", &[12, 15]),
        i32_val(&pcode_out.pcode, "clamp_add", &[-12, -15]),
        i32_val(&pcode_out.pcode, "clamp_add", &[-3, 7]),
        i32_val(&pcode_out.pcode, "sum_to", &[0]),
        i32_val(&pcode_out.pcode, "sum_to", &[10]),
        i32_val(&pcode_out.pcode, "countdown", &[7]),
        i32_val(&pcode_out.pcode, "fact", &[0]),
        i32_val(&pcode_out.pcode, "fact", &[6]),
        i32_val(&pcode_out.pcode, "abs_val", &[-42]),
        i32_val(&pcode_out.pcode, "abs_val", &[17]),
        i32_val(&pcode_out.pcode, "compose_calls", &[5, 8]),
        i32_val(&pcode_out.pcode, "bitwise_mix", &[123, 45]),
        i32_val(&pcode_out.pcode, "bitwise_mix", &[-77, 13]),
        i32_val(&pcode_out.pcode, "sdiv_mod", &[-17, 5]),
        i32_val(&pcode_out.pcode, "sdiv_mod", &[17, 0]),
        u64_val(&u_pcode_out.pcode, "udiv_u32", &[0xFFFF_FFFE, 2]),
        u64_val(&u_pcode_out.pcode, "urem_u32", &[0xFFFF_FFFD, 10]),
        u64_val(&u_pcode_out.pcode, "mul5_equiv", &[123_456_789]),
        u64_val(&u_pcode_out.pcode, "logical_mix", &[3, 5]),
        u64_val(&u_pcode_out.pcode, "logical_mix", &[-1, 5]),
    ];
    let pcode_stdout = format!("{}\n", expected.join("\n"));
    assert_eq!(
        pcode_stdout, ref_stdout,
        "P-code interpreter diverged from clang C oracle"
    );
}

fn i32_val(module: &fission_compiler::LoweredModule, name: &str, args: &[i64]) -> String {
    match execute_pcode(module, name, args, DEFAULT_STEP_BUDGET) {
        ExecOutcome::Value { signed_value, .. } => signed_value.to_string(),
        other => panic!("{name}({args:?}) failed: {other:?}"),
    }
}

fn u64_val(module: &fission_compiler::LoweredModule, name: &str, args: &[i64]) -> String {
    match execute_pcode(module, name, args, DEFAULT_STEP_BUDGET) {
        ExecOutcome::Value { value, .. } => value.to_string(),
        other => panic!("{name}({args:?}) failed: {other:?}"),
    }
}

#[test]
fn llvm_ir_traps_on_div_by_zero_and_signed_div_overflow() {
    let source = r#"
int32_t sdiv(int32_t a, int32_t b) { return a / b; }
uint32_t udiv(uint32_t a, uint32_t b) { return a / b; }
"#;
    let out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("trap.c", source, &LlvmIrBackend)
        .expect("emit llvm ir");
    let text = String::from_utf8(out.artifact.bytes.clone()).expect("utf8");
    assert!(
        text.contains("@llvm.trap()"),
        "missing llvm.trap guard:\n{text}"
    );

    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang trap execution test: clang not found");
        return;
    };

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("fission-llvm-trap-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ll = dir.join("trap.ll");
    let main = dir.join("main.c");
    let bin = dir.join("trap_bin");

    std::fs::write(&ll, &out.artifact.bytes).expect("write ll");
    std::fs::write(
        &main,
        r#"
#include <stdint.h>
#include <stdlib.h>
int32_t sdiv(int32_t, int32_t);
uint32_t udiv(uint32_t, uint32_t);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (argv[1][0] == '0') return (int)udiv(10u, 0u);
    if (argv[1][0] == '1') return (int)sdiv((int32_t)0x80000000u, -1);
    return 0;
}
"#,
    )
    .expect("write main.c");

    let build = Command::new(&clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll)
        .arg(&main)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("clang trap build");
    assert!(
        build.status.success(),
        "clang trap build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let div0 = Command::new(&bin).arg("0").output().expect("run div0");
    let ovf = Command::new(&bin).arg("1").output().expect("run ovf");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !div0.status.success(),
        "udiv(10, 0) must trap, got {:?}",
        div0.status
    );
    assert!(
        !ovf.status.success(),
        "sdiv(INT_MIN, -1) must trap, got {:?}",
        ovf.status
    );
}
