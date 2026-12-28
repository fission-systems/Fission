//! COMP-02 differential oracle tests: compares
//! 1. Backend C (`fission-compiler` → `PcodeFunction` → `execute_pcode`)
//! 2. Backend A (`fission-compiler` → `LlvmIrBackend` → external `clang`)
//! 3. External reference compiler (`clang`/`gcc` on the original C source)
//!
//! Skips external-toolchain assertions gracefully when `clang` is not present.

use crate::common;

use std::process::Command;

use common::{CONTROL_CASES, CONTROL_CORPUS};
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

const MEM_CORPUS: &str = r#"
void swap_i32(int *a, int *b) {
    int tmp = *a;
    *a = *b;
    *b = tmp;
}

int test_swap(int x, int y) {
    swap_i32(&x, &y);
    return x * 100 + y;
}

void reverse_arr(int *a, int n) {
    int lo = 0;
    int hi = n - 1;
    while (lo < hi) {
        swap_i32(a + lo, a + hi);
        lo += 1;
        hi -= 1;
    }
}

int weighted_sum(int arr[], int n) {
    int acc = 0;
    for (int i = 0; i < n; i += 1) {
        acc += arr[i] * (i + 1);
    }
    return acc;
}

int test_reverse_and_sum(int s) {
    int a[5] = {s, s + 2, s + 4, s + 6};
    a[4] = s * 3;
    reverse_arr(a, 5);
    return weighted_sum(a, 5);
}

int test_ptr_to_ptr_and_diff(int x) {
    int a[4] = {x, x + 10, x + 20, x + 30};
    int *p = &a[1];
    int **pp = &p;
    **pp += 5;
    int *q = a + 4;
    int diff = (int)(q - p);
    return a[1] + a[3] + diff;
}

int test_rec_stack(int n) {
    int buf[2] = {n, n + 1};
    if (n <= 0) {
        return buf[0] + buf[1];
    }
    return buf[0] * buf[1] + test_rec_stack(n - 1);
}

uint32_t test_byte_order_store(uint32_t v) {
    uint32_t x = v;
    uint8_t *bp = (uint8_t *)&x;
    return (uint32_t)bp[0] + ((uint32_t)bp[1] << 8) + ((uint32_t)bp[2] << 16) + ((uint32_t)bp[3] << 24);
}
"#;

#[test]
fn memory_and_pointer_corpus_matches_pcode_llvm_and_clang_oracle() {
    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang memory differential test: clang not found");
        return;
    };

    let ir_out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("mem.c", MEM_CORPUS, &LlvmIrBackend)
        .expect("emit mem llvm ir");
    let pcode_out = Compiler::new()
        .compile_c("mem.c", MEM_CORPUS, &InterpreterBackend)
        .expect("compile mem pcode");

    let harness = r#"
#include <stdint.h>
#include <stdio.h>
int test_swap(int, int);
int test_reverse_and_sum(int);
int test_ptr_to_ptr_and_diff(int);
int test_rec_stack(int);
uint32_t test_byte_order_store(uint32_t);
int main(void) {
    printf("%d\n", test_swap(3, 9));
    printf("%d\n", test_swap(-7, 14));
    printf("%d\n", test_reverse_and_sum(5));
    printf("%d\n", test_reverse_and_sum(-3));
    printf("%d\n", test_ptr_to_ptr_and_diff(11));
    printf("%d\n", test_rec_stack(6));
    printf("%u\n", test_byte_order_store(0x12345678u));
    return 0;
}
"#;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "fission-comp-memdiff-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ll_path = dir.join("mem.ll");
    let c_path = dir.join("ref.c");
    let main_path = dir.join("main.c");
    let llvm_bin = dir.join("from_llvm");
    let ref_bin = dir.join("from_ref");

    std::fs::write(&ll_path, &ir_out.artifact.bytes).expect("write ll");
    std::fs::write(&c_path, format!("#include <stdint.h>\n{MEM_CORPUS}\n")).expect("write ref.c");
    std::fs::write(&main_path, harness).expect("write main.c");

    let build_llvm = Command::new(&clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll_path)
        .arg(&main_path)
        .arg("-o")
        .arg(&llvm_bin)
        .output()
        .expect("clang mem llvm build");
    assert!(
        build_llvm.status.success(),
        "clang mem llvm build failed: {}",
        String::from_utf8_lossy(&build_llvm.stderr)
    );

    let build_ref = Command::new(&clang)
        .args(["-O2"])
        .arg(&c_path)
        .arg(&main_path)
        .arg("-o")
        .arg(&ref_bin)
        .output()
        .expect("clang mem ref build");
    assert!(
        build_ref.status.success(),
        "clang mem ref build failed: {}",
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
        "LLVM IR memory backend diverged from clang C oracle"
    );

    let expected: Vec<String> = vec![
        i32_val(&pcode_out.pcode, "test_swap", &[3, 9]),
        i32_val(&pcode_out.pcode, "test_swap", &[-7, 14]),
        i32_val(&pcode_out.pcode, "test_reverse_and_sum", &[5]),
        i32_val(&pcode_out.pcode, "test_reverse_and_sum", &[-3]),
        i32_val(&pcode_out.pcode, "test_ptr_to_ptr_and_diff", &[11]),
        i32_val(&pcode_out.pcode, "test_rec_stack", &[6]),
        u64_val(&pcode_out.pcode, "test_byte_order_store", &[0x1234_5678]),
    ];
    let pcode_stdout = format!("{}\n", expected.join("\n"));
    assert_eq!(
        pcode_stdout, ref_stdout,
        "P-code interpreter memory backend diverged from clang C oracle"
    );
}

#[test]
fn llvm_ir_traps_on_null_dereference() {
    let source = "int deref(int *p) { return *p; }\n";
    let out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("null.c", source, &LlvmIrBackend)
        .expect("emit null llvm ir");
    let text = String::from_utf8(out.artifact.bytes.clone()).expect("utf8");
    assert!(
        text.contains("@llvm.trap()"),
        "missing llvm.trap guard for null dereference:\n{text}"
    );

    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang null trap test: clang not found");
        return;
    };

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("fission-llvm-null-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ll = dir.join("null.ll");
    let main = dir.join("main.c");
    let bin = dir.join("null_bin");

    std::fs::write(&ll, &out.artifact.bytes).expect("write ll");
    std::fs::write(
        &main,
        "int deref(int *p);\nint main(void) { return deref((int *)0); }\n",
    )
    .expect("write main.c");

    let build = Command::new(&clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll)
        .arg(&main)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("clang null build");
    assert!(
        build.status.success(),
        "clang null build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let status = Command::new(&bin).output().expect("run null_bin").status;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!status.success(), "deref(NULL) must trap, got {status:?}");
}

const STRUCT_GLOBAL_CORPUS: &str = r#"
struct Pair {
    int8_t a;
    int32_t b;
    int8_t c;
    int64_t d;
};

struct Node {
    int value;
    struct Node *next;
};

int g_sum = 100;
int g_zero;
int g_weights[4] = {1, 3, 5};
struct Pair g_pair = {-2, 42, 7, 1000};

void add_to_global(int x) {
    g_sum += x;
    g_zero += 1;
}

int test_struct_global_layout(int delta) {
    add_to_global(delta);
    int w = 0;
    for (int i = 0; i < 4; i += 1) {
        w += g_weights[i];
    }
    g_pair.b += delta;
    return g_sum + g_zero * 10 + w + (int)g_pair.a + g_pair.b + (int)g_pair.c + (int)g_pair.d;
}

int test_padded_struct_array(int k) {
    struct Pair arr[3] = {
        {1, k, 2, 10},
        {3, k * 2, 4, 20},
        {5, k * 3, 6, 30}
    };
    struct Pair *p = arr + 1;
    p->d += 7;
    int span = (int)((arr + 3) - p);
    return (int)arr[0].a + arr[1].b + (int)arr[1].d + arr[2].b + (int)arr[2].d + span;
}

int test_list_walk(int a, int b, int c) {
    struct Node n3 = {c, NULL};
    struct Node n2 = {b, &n3};
    struct Node n1 = {a, &n2};
    struct Node *cur = &n1;
    int total = 0;
    while (cur != NULL) {
        total = total * 10 + cur->value;
        cur = cur->next;
    }
    return total;
}
"#;

#[test]
fn struct_and_global_corpus_matches_pcode_llvm_and_clang_oracle() {
    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang struct/global differential test: clang not found");
        return;
    };

    let ir_out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("sg.c", STRUCT_GLOBAL_CORPUS, &LlvmIrBackend)
        .expect("emit struct/global llvm ir");
    let pcode_out = Compiler::new()
        .compile_c("sg.c", STRUCT_GLOBAL_CORPUS, &InterpreterBackend)
        .expect("compile struct/global pcode");

    let harness = r#"
#include <stdint.h>
#include <stdio.h>
int test_struct_global_layout(int);
int test_padded_struct_array(int);
int test_list_walk(int, int, int);
int main(void) {
    printf("%d\n", test_struct_global_layout(5));
    printf("%d\n", test_padded_struct_array(11));
    printf("%d\n", test_list_walk(3, 7, 9));
    return 0;
}
"#;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "fission-comp-sgdiff-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ll_path = dir.join("sg.ll");
    let c_path = dir.join("ref.c");
    let main_path = dir.join("main.c");
    let llvm_bin = dir.join("from_llvm");
    let ref_bin = dir.join("from_ref");

    std::fs::write(&ll_path, &ir_out.artifact.bytes).expect("write ll");
    std::fs::write(
        &c_path,
        format!("#include <stdint.h>\n#include <stddef.h>\n{STRUCT_GLOBAL_CORPUS}\n"),
    )
    .expect("write ref.c");
    std::fs::write(&main_path, harness).expect("write main.c");

    let build_llvm = Command::new(&clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll_path)
        .arg(&main_path)
        .arg("-o")
        .arg(&llvm_bin)
        .output()
        .expect("clang sg llvm build");
    assert!(
        build_llvm.status.success(),
        "clang sg llvm build failed: {}",
        String::from_utf8_lossy(&build_llvm.stderr)
    );

    let build_ref = Command::new(&clang)
        .args(["-O2"])
        .arg(&c_path)
        .arg(&main_path)
        .arg("-o")
        .arg(&ref_bin)
        .output()
        .expect("clang sg ref build");
    assert!(
        build_ref.status.success(),
        "clang sg ref build failed: {}",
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
        "LLVM IR struct/global backend diverged from clang C oracle"
    );

    let expected = [
        i32_val(&pcode_out.pcode, "test_struct_global_layout", &[5]),
        i32_val(&pcode_out.pcode, "test_padded_struct_array", &[11]),
        i32_val(&pcode_out.pcode, "test_list_walk", &[3, 7, 9]),
    ];
    let pcode_stdout = format!("{}\n", expected.join("\n"));
    assert_eq!(
        pcode_stdout, ref_stdout,
        "P-code interpreter struct/global backend diverged from clang C oracle"
    );
}

/// The shared control corpus: LLVM IR output linked by clang must print what
/// clang prints for the original C source.
#[test]
fn control_corpus_matches_llvm_and_clang_oracle() {
    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang control-flow differential test: clang not found");
        return;
    };
    let ir = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("control.c", CONTROL_CORPUS, &LlvmIrBackend)
        .expect("emit control llvm ir");

    let prelude = "#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n";
    let reference = format!("{prelude}{CONTROL_CORPUS}\n");
    let mut harness = String::from(prelude);
    let mut calls = String::new();
    let mut declared = std::collections::BTreeSet::new();
    for &(name, args, _) in CONTROL_CASES {
        let arity = args.len();
        if declared.insert(name) {
            // The corpus definitions are the prototypes: copy their first line.
            let signature = CONTROL_CORPUS
                .lines()
                .find(|line| line.contains(&format!(" {name}(")) && line.contains('{'))
                .unwrap_or_else(|| panic!("no definition of {name}"));
            let prototype = signature.split('{').next().unwrap().trim_end();
            harness.push_str(&format!("{prototype};\n"));
        }
        let rendered: Vec<String> = args
            .iter()
            .map(|value| {
                if *value == i64::MIN {
                    "(-9223372036854775807ll - 1)".to_string()
                } else {
                    format!("{value}ll")
                }
            })
            .collect();
        assert_eq!(rendered.len(), arity);
        calls.push_str(&format!(
            "    printf(\"%lld\\n\", (long long){name}({}));\n",
            rendered.join(", ")
        ));
    }
    harness.push_str(&format!("int main(void) {{\n{calls}    return 0;\n}}\n"));

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "fission-comp-control-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("control.ll"), &ir.artifact.bytes).expect("write ll");
    std::fs::write(dir.join("ref.c"), reference).expect("write ref.c");
    std::fs::write(dir.join("main.c"), harness).expect("write main.c");

    let run = |unit: &str, bin: &str| {
        let build = Command::new(&clang)
            .args(["-O2", "-w", "-Wno-override-module"])
            .arg(dir.join(unit))
            .arg(dir.join("main.c"))
            .arg("-o")
            .arg(dir.join(bin))
            .output()
            .expect("run clang");
        assert!(
            build.status.success(),
            "clang build of {unit} failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        let out = Command::new(dir.join(bin)).output().expect("run binary");
        assert!(out.status.success(), "{bin} exited with {:?}", out.status);
        String::from_utf8(out.stdout).expect("utf8")
    };
    let from_llvm = run("control.ll", "from_llvm");
    let from_ref = run("ref.c", "from_ref");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(from_llvm, from_ref, "LLVM IR backend diverged from clang");
    let expected: String = CONTROL_CASES
        .iter()
        .map(|(_, _, value)| format!("{value}\n"))
        .collect();
    assert_eq!(from_ref, expected, "embedded expectations are stale");
}
