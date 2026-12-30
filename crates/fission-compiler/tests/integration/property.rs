//! COMP-TEST-01: Deterministic differential fuzzer (zero external deps).
//!
//! Generates 80 random well-defined scalar C functions combining arithmetic,
//! bitwise ops, masked shifts, guarded signed/unsigned division, comparisons,
//! short-circuit `&&`/`||`, ternary `?:`, `if`/`else`, and bounded loops, then
//! checks agreement across:
//! 1. `fission-compiler` V0 validator (including dominance)
//! 2. Backend C (`PcodeFunction` → `execute_pcode`)
//! 3. Backend A (`LlvmIrBackend` → external `clang -O2`)
//! 4. External reference compiler (`clang -O2` on original C source)

use std::process::Command;

use fission_compiler::{
    ArtifactKind, Compiler, DEFAULT_STEP_BUDGET, ExecOutcome, InterpreterBackend, LlvmIrBackend,
    OptLevel, execute_pcode, find_clang,
};

pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn pick(&mut self, upper: usize) -> usize {
        (self.next() as usize) % upper
    }
}

fn gen_expr(rng: &mut Rng, depth: usize) -> String {
    if depth == 0 {
        return match rng.pick(4) {
            0 => "a".to_string(),
            1 => "b".to_string(),
            2 => "c".to_string(),
            _ => format!("{}u", (rng.next() % 17) + 1),
        };
    }
    match rng.pick(9) {
        0 => format!(
            "({} + {})",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        1 => format!(
            "({} - {})",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        2 => format!(
            "({} * {})",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        3 => format!(
            "({} ^ {})",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        4 => format!(
            "({} & {})",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        5 => format!(
            "({} | {})",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        6 => format!(
            "({} << ({} & 7u))",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        7 => format!(
            "({} >> ({} & 7u))",
            gen_expr(rng, depth - 1),
            gen_expr(rng, depth - 1)
        ),
        _ => {
            let cond = match rng.pick(3) {
                0 => format!(
                    "({} < {})",
                    gen_expr(rng, depth - 1),
                    gen_expr(rng, depth - 1)
                ),
                1 => format!(
                    "(({} != 0u) && ({} > 1u))",
                    gen_expr(rng, depth - 1),
                    gen_expr(rng, depth - 1)
                ),
                _ => format!(
                    "(({} == 0u) || ({} <= 5u))",
                    gen_expr(rng, depth - 1),
                    gen_expr(rng, depth - 1)
                ),
            };
            format!(
                "({cond} ? {} : {})",
                gen_expr(rng, depth - 1),
                gen_expr(rng, depth - 1)
            )
        }
    }
}

fn gen_program(rng: &mut Rng, count: usize) -> String {
    let mut src = String::new();
    for i in 0..count {
        let e1 = gen_expr(rng, 2);
        let e2 = gen_expr(rng, 2);
        let kind = rng.pick(3);
        let fn_body = match kind {
            0 => format!(
                "uint32_t f{i}(uint32_t a, uint32_t b, uint32_t c) {{\n    uint32_t d = {e1};\n    uint32_t r = (d != 0u) ? ({e2} / d) : {e2};\n    return r;\n}}\n"
            ),
            1 => format!(
                "uint32_t f{i}(uint32_t a, uint32_t b, uint32_t c) {{\n    uint32_t acc = {e1};\n    for (uint32_t k = 0u; k < (a & 3u); k += 1u) {{\n        acc = acc + ({e2} ^ k);\n    }}\n    return acc;\n}}\n"
            ),
            _ => format!(
                "uint32_t f{i}(uint32_t a, uint32_t b, uint32_t c) {{\n    uint32_t x = {e1};\n    if ((x & 1u) != 0u && c != 0u) {{\n        return (x % c) + {e2};\n    }} else {{\n        return x ^ {e2};\n    }}\n}}\n"
            ),
        };
        src.push_str(&fn_body);
    }
    src
}

#[test]
fn differential_fuzz_80_programs_three_way() {
    const COUNT: usize = 80;
    let mut rng = Rng(0xF155_104C_0001_2026);
    let source = gen_program(&mut rng, COUNT);

    let pcode_out = Compiler::new()
        .compile_c("fuzz.c", &source, &InterpreterBackend)
        .expect("compile fuzz programs to p-code");
    let llvm_out = Compiler::new()
        .emit(ArtifactKind::LlvmIr)
        .optimization(OptLevel::O2)
        .compile_c("fuzz.c", &source, &LlvmIrBackend)
        .expect("compile fuzz programs to llvm ir");

    let inputs: &[(i64, i64, i64)] = &[(0, 0, 0), (1, 2, 3), (7, 13, 5), (0xFFFF_FFF1, 9, 4)];

    // Check P-code interpreter always terminates cleanly on every generated case.
    let mut pcode_lines = Vec::with_capacity(COUNT * inputs.len());
    for i in 0..COUNT {
        let name = format!("f{i}");
        for &(a, b, c) in inputs {
            match execute_pcode(&pcode_out.pcode, &name, &[a, b, c], DEFAULT_STEP_BUDGET) {
                ExecOutcome::Value { value, .. } => pcode_lines.push(value.to_string()),
                other => panic!("{name}({a}, {b}, {c}) unexpected outcome: {other:?}"),
            }
        }
    }

    let Some(clang) = find_clang() else {
        eprintln!("skipping external clang differential fuzz: clang not found");
        return;
    };

    let mut harness = String::from("#include <stdint.h>\n#include <stdio.h>\n");
    for i in 0..COUNT {
        harness.push_str(&format!("uint32_t f{i}(uint32_t, uint32_t, uint32_t);\n"));
    }
    harness.push_str("int main(void) {\n");
    for i in 0..COUNT {
        for &(a, b, c) in inputs {
            harness.push_str(&format!(
                "    printf(\"%u\\n\", f{i}({}u, {}u, {}u));\n",
                a as u32, b as u32, c as u32
            ));
        }
    }
    harness.push_str("    return 0;\n}\n");

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("fission-diff-fuzz-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ll = dir.join("fuzz.ll");
    let c = dir.join("fuzz.c");
    let main = dir.join("main.c");
    let bin_ll = dir.join("bin_ll");
    let bin_c = dir.join("bin_c");

    std::fs::write(&ll, &llvm_out.artifact.bytes).expect("write ll");
    std::fs::write(&c, format!("#include <stdint.h>\n{source}")).expect("write c");
    std::fs::write(&main, &harness).expect("write main");

    let out_ll = Command::new(&clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll)
        .arg(&main)
        .arg("-o")
        .arg(&bin_ll)
        .output()
        .expect("clang ll");
    assert!(
        out_ll.status.success(),
        "clang ll failed: {}",
        String::from_utf8_lossy(&out_ll.stderr)
    );
    let out_c = Command::new(&clang)
        .args(["-O2"])
        .arg(&c)
        .arg(&main)
        .arg("-o")
        .arg(&bin_c)
        .output()
        .expect("clang c");
    assert!(
        out_c.status.success(),
        "clang c failed: {}",
        String::from_utf8_lossy(&out_c.stderr)
    );

    let ll_stdout =
        String::from_utf8(Command::new(&bin_ll).output().expect("run ll").stdout).expect("utf8");
    let c_stdout =
        String::from_utf8(Command::new(&bin_c).output().expect("run c").stdout).expect("utf8");
    let _ = std::fs::remove_dir_all(&dir);

    let pcode_stdout = format!("{}\n", pcode_lines.join("\n"));
    assert_eq!(
        ll_stdout, c_stdout,
        "LLVM IR diverged from clang C oracle on fuzz corpus"
    );
    assert_eq!(
        pcode_stdout, c_stdout,
        "P-code interpreter diverged from clang C oracle on fuzz corpus"
    );
}
