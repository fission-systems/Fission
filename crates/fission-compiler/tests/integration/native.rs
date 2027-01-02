//! Native RV64I / AArch64 code generation, executed in Fission's emulator.
//! The oracles are the `clang` values of the shared corpus, the P-code
//! interpreter for generated programs, and `clang`-compiled callers for the ABI.

use std::process::Command;

use fission_compiler::{
    ArtifactKind, Compiler, DEFAULT_STEP_BUDGET, ExecOutcome, InterpreterBackend, NativeBackend,
    ScalarType, SemanticContract, compile_c_to_ir, execute_pcode, find_clang,
};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use crate::common::{CONTROL_CASES, CONTROL_CORPUS, large_frame_program};
use crate::image::{Image, Isa, Machine, u32_at};
use crate::property::Rng;

pub(crate) fn object(source: &str, isa: Isa) -> Vec<u8> {
    Compiler::new()
        .emit(ArtifactKind::ObjectFile)
        .target(isa.target())
        .compile_c("native.c", source, &NativeBackend)
        .unwrap_or_else(|e| panic!("{}: {e}", isa.target()))
        .artifact
        .bytes
}

fn machine(source: &str, isa: Isa) -> Machine {
    Machine::new(isa, Image::link_object(&object(source, isa)))
}

/// The return type of every function, to read a return register as C would.
fn return_types(source: &str) -> std::collections::BTreeMap<String, ScalarType> {
    compile_c_to_ir("native.c", source, SemanticContract::default())
        .expect("compile")
        .functions
        .into_iter()
        .map(|f| (f.name, f.return_type))
        .collect()
}

#[test]
fn native_code_computes_the_clang_values_of_the_shared_corpus() {
    let types = return_types(CONTROL_CORPUS);
    for isa in Isa::ALL {
        let mut machine = machine(CONTROL_CORPUS, isa);
        let mut wrong = Vec::new();
        for &(name, args, expected) in CONTROL_CASES {
            let got = machine
                .call(name, args)
                .map(|raw| types[name].sign_extend_i64(raw))
                .map_err(|stopped| stopped.detail);
            if got != Ok(expected) {
                wrong.push(format!("{name}({args:?}) = {got:?}, expected {expected}"));
            }
        }
        assert!(wrong.is_empty(), "{}:\n{}", isa.target(), wrong.join("\n"));
    }
}

const TYPES: [&str; 8] = [
    "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
];

fn typed_expr(rng: &mut Rng, depth: usize) -> String {
    if depth == 0 {
        return match rng.pick(5) {
            0 => "a".to_string(),
            1 => "b".to_string(),
            2 => "c".to_string(),
            3 => format!("{}", rng.pick(9)),
            _ => format!("({}){}ull", TYPES[rng.pick(8)], rng.next()),
        };
    }
    let lhs = typed_expr(rng, depth - 1);
    let rhs = typed_expr(rng, depth - 1);
    const BINARY: [&str; 16] = [
        "+", "-", "*", "/", "%", "&", "|", "^", "==", "!=", "<", "<=", ">", ">=", "&&", "||",
    ];
    match rng.pick(6) {
        0 => format!("({lhs} << ({rhs} & 31))"),
        1 => format!("({lhs} >> ({rhs} & 31))"),
        2 => format!("({}){lhs}", TYPES[rng.pick(8)]),
        3 => format!("({}{lhs})", ["-", "~", "!"][rng.pick(3)]),
        4 => format!("({} ? {lhs} : {rhs})", typed_expr(rng, depth - 1)),
        _ => format!("({lhs} {} {rhs})", BINARY[rng.pick(BINARY.len())]),
    }
}

/// `f{i}(T1 a, T2 b, T3 c)` over mixed widths and signedness.
fn typed_program(rng: &mut Rng, count: usize) -> String {
    let mut source = String::new();
    for i in 0..count {
        let types: Vec<&str> = (0..4).map(|_| TYPES[rng.pick(8)]).collect();
        let first = typed_expr(rng, 3);
        let second = typed_expr(rng, 2);
        let op = ["+=", "-=", "*=", "^=", "|=", "&="][rng.pick(6)];
        source.push_str(&format!(
            "{ret} f{i}({a} a, {b} b, {c} c) {{\n    {ret} x = {first};\n    x {op} {second};\n    return x;\n}}\n",
            ret = types[0],
            a = types[1],
            b = types[2],
            c = types[3],
        ));
    }
    source
}

/// Every generated call either returns the interpreter's value or faults in
/// both.
#[test]
fn native_code_matches_the_pcode_interpreter_on_generated_programs() {
    const COUNT: usize = 150;
    let source = typed_program(&mut Rng(0xF155_104C_0006_2026), COUNT);
    let lowered = Compiler::new()
        .compile_c("typed.c", &source, &InterpreterBackend)
        .expect("compile generated programs")
        .pcode;
    let types = return_types(&source);
    let inputs: &[[i64; 3]] = &[
        [0, 0, 0],
        [1, 2, 3],
        [-1, -2, 7],
        [127, 128, -128],
        [0x7FFF_FFFF, -0x8000_0000, -1],
        [i64::MIN, -1, i64::MAX],
    ];

    let (mut values, mut faults) = (0, 0);
    for isa in Isa::ALL {
        let mut machine = machine(&source, isa);
        for i in 0..COUNT {
            let name = format!("f{i}");
            for args in inputs {
                let native = machine
                    .call(&name, args)
                    .map(|raw| types[&name].sign_extend_i64(raw));
                match execute_pcode(&lowered, &name, args, DEFAULT_STEP_BUDGET) {
                    ExecOutcome::Value { signed_value, .. } => {
                        let native = native.map_err(|s| s.detail);
                        assert_eq!(native, Ok(signed_value), "{isa:?} {name}{args:?}");
                        values += 1;
                    }
                    ExecOutcome::Fault { reason } => {
                        assert!(native.is_err(), "{isa:?} {name}{args:?}: {reason}");
                        faults += 1;
                    }
                    other => panic!("{name}{args:?}: {other:?}"),
                }
            }
        }
    }
    // Both paths must have been exercised for the comparison to mean much.
    assert!(
        values > 1000 && faults > 20,
        "{values} values, {faults} faults"
    );
}

#[test]
fn native_code_traps_instead_of_computing_undefined_results() {
    let source = r#"
int null_load(int x) { int *p = NULL; return *p + x; }
int null_store(int x) { int *p = NULL; *p = x; return 0; }
int null_call(int x) { int (*f)(int) = NULL; return f(x); }
int divide(int a, int b) { return a / b; }
int64_t remainder64(int64_t a, int64_t b) { return a % b; }
uint32_t udivide(uint32_t a, uint32_t b) { return a / b; }
"#;
    for isa in Isa::ALL {
        let trap = match isa {
            Isa::Riscv64 => 0x0010_0073,
            Isa::Aarch64 => 0xD420_0020,
        };
        let mut machine = machine(source, isa);
        let cases: &[(&str, &[i64])] = &[
            ("null_load", &[1]),
            ("null_store", &[1]),
            ("null_call", &[1]),
            ("divide", &[1, 0]),
            ("divide", &[-0x8000_0000, -1]),
            ("remainder64", &[1, 0]),
            ("remainder64", &[i64::MIN, -1]),
            ("udivide", &[1, 0]),
        ];
        for &(name, args) in cases {
            let stopped = machine
                .call(name, args)
                .expect_err(&format!("{isa:?} {name}{args:?} returned"));
            assert_eq!(
                stopped.instruction, trap,
                "{isa:?} {name}{args:?}: {}",
                stopped.detail
            );
        }
        assert_eq!(machine.call("divide", &[-7, 2]).unwrap() as i32, -3);
    }
}

/// An oracle independent of the SLEIGH lifter used to choose the ALU forms.
/// Include the shift-count boundary, wraparound and both signs.
#[test]
fn native_integer_operations_match_rust_at_boundary_operands() {
    let source = r#"
uint64_t add(uint64_t a, uint64_t b) { return a + b; }
uint64_t sub(uint64_t a, uint64_t b) { return a - b; }
uint64_t band(uint64_t a, uint64_t b) { return a & b; }
uint64_t bor(uint64_t a, uint64_t b) { return a | b; }
uint64_t bxor(uint64_t a, uint64_t b) { return a ^ b; }
uint64_t shl(uint64_t a, uint64_t b) { return a << (b & 63); }
uint64_t shr(uint64_t a, uint64_t b) { return a >> (b & 63); }
int64_t sar(int64_t a, uint64_t b) { return a >> (b & 63); }
uint64_t mul(uint64_t a, uint64_t b) { return a * b; }
uint64_t udiv(uint64_t a, uint64_t b) { return a / b; }
uint64_t urem(uint64_t a, uint64_t b) { return a % b; }
int64_t sdiv(int64_t a, int64_t b) { return a / b; }
int64_t srem(int64_t a, int64_t b) { return a % b; }
"#;
    const OPERANDS: [u64; 18] = [
        0,
        1,
        2,
        3,
        7,
        63,
        64,
        65,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_FFFF,
        1 << 32,
        i64::MAX as u64,
        1 << 63,
        (1 << 63) + 1,
        u64::MAX - 1,
        u64::MAX,
        0x9E37_79B9_7F4A_7C15,
    ];
    for isa in Isa::ALL {
        let mut machine = machine(source, isa);
        let mut check = |name: &str, a: u64, b: u64, expected: u64| {
            let got = machine
                .call(name, &[a as i64, b as i64])
                .map_err(|s| s.detail);
            assert_eq!(got, Ok(expected), "{isa:?} {name}({a:#x}, {b:#x})");
        };
        for a in OPERANDS {
            for b in OPERANDS {
                check("add", a, b, a.wrapping_add(b));
                check("sub", a, b, a.wrapping_sub(b));
                check("band", a, b, a & b);
                check("bor", a, b, a | b);
                check("bxor", a, b, a ^ b);
                check("shl", a, b, a.wrapping_shl(b as u32));
                check("shr", a, b, a.wrapping_shr(b as u32));
                check("sar", a, b, (a as i64).wrapping_shr(b as u32) as u64);
                check("mul", a, b, a.wrapping_mul(b));
                if b == 0 {
                    continue;
                }
                check("udiv", a, b, a / b);
                check("urem", a, b, a % b);
                let (sa, sb) = (a as i64, b as i64);
                if let (Some(q), Some(r)) = (sa.checked_div(sb), sa.checked_rem(sb)) {
                    check("sdiv", a, b, q as u64);
                    check("srem", a, b, r as u64);
                }
            }
        }
    }
}

/// Offsets past every immediate field, branches past RV64's ±4 KiB and stack
/// arguments read across a large frame.
#[test]
fn native_code_handles_large_frames_long_branches_and_stack_arguments() {
    let (source, expected) = large_frame_program(1200);
    for isa in Isa::ALL {
        let mut machine = machine(&source, isa);
        let got = machine.call("outer", &[3]).map_err(|s| s.detail);
        assert_eq!(got, Ok(expected as u64), "{isa:?}");
    }
}

#[test]
fn riscv64_output_uses_only_base_integer_instructions() {
    let text = Image::text_of_object(&object(CONTROL_CORPUS, Isa::Riscv64));
    assert!(!text.is_empty() && text.len() % 4 == 0);
    for offset in (0..text.len()).step_by(4) {
        let word = u32_at(&text, offset);
        let opcode = word & 0x7F;
        // LUI, AUIPC, JAL, JALR, BRANCH, LOAD, STORE, OP-IMM, OP, OP-IMM-32,
        // OP-32 and SYSTEM: the RV64I major opcodes.
        assert!(
            matches!(
                opcode,
                0x37 | 0x17 | 0x6F | 0x67 | 0x63 | 0x03 | 0x23 | 0x13 | 0x33 | 0x1B | 0x3B | 0x73
            ),
            "{offset:#x}: {word:#010x}"
        );
        // funct7 = 1 in OP / OP-32 is the M extension.
        assert!(
            !(matches!(opcode, 0x33 | 0x3B) && word >> 25 == 1),
            "M instruction at {offset:#x}: {word:#010x}"
        );
    }
}

#[test]
fn native_output_is_deterministic_and_unsupported_requests_are_diagnosed() {
    for isa in Isa::ALL {
        assert_eq!(object(CONTROL_CORPUS, isa), object(CONTROL_CORPUS, isa));
    }
    let request = |target: &str, emit: ArtifactKind| {
        Compiler::new()
            .emit(emit)
            .target(target)
            .compile_c("n.c", "int f(void) { return 1; }", &NativeBackend)
            .map(|_| ())
            .expect_err(target)
            .diagnostics[0]
            .code
            .clone()
    };
    assert_eq!(
        request("x86_64", ArtifactKind::ObjectFile),
        "NATIVE_UNSUPPORTED_TARGET"
    );
    assert_eq!(
        request("aarch64", ArtifactKind::LlvmIr),
        "NATIVE_UNSUPPORTED_EMIT"
    );
}

/// A `clang`-compiled caller and our callee must agree on the platform ABI in
/// both directions, including through function pointers.
#[test]
fn native_code_follows_the_platform_abi_of_clang_callers() {
    let ours = r#"
int narrow(int8_t a, uint8_t b, int16_t c, uint16_t d, int e, uint32_t f, int64_t g, uint64_t h, int8_t i, uint32_t j, int16_t k) {
    if (a != -1) return 1;
    if (b != 200) return 2;
    if (c != -300) return 3;
    if (d != 60000) return 4;
    if (e != -5) return 5;
    if (f != 4000000000u) return 6;
    if (g != -7) return 7;
    if (h != 0x8000000000000001ull) return 8;
    if (i != -9) return 9;
    if (j != 4294967295u) return 10;
    if (k != -11) return 11;
    return 0;
}
uint32_t high_u32(uint32_t x) { return x + 1u; }
uint8_t low_u8(int x) { return (uint8_t)x; }
int8_t low_i8(int x) { return (int8_t)x; }
int calls_back(int (*f)(int8_t, uint32_t, int64_t), int x) { return f((int8_t)-x, 4000000000u + 1u, -3); }
int64_t calls_back_many(int64_t (*f)(int, int, int, int, int, int, int, int, int8_t, uint32_t), int x) {
    return f(x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7, (int8_t)-x, 4000000000u);
}
"#;
    let caller = r#"
#include <stdint.h>
int narrow(int8_t, uint8_t, int16_t, uint16_t, int, uint32_t, int64_t, uint64_t, int8_t, uint32_t, int16_t);
uint32_t high_u32(uint32_t);
uint8_t low_u8(int);
int8_t low_i8(int);
int calls_back(int (*)(int8_t, uint32_t, int64_t), int);
int64_t calls_back_many(int64_t (*)(int, int, int, int, int, int, int, int, int8_t, uint32_t), int);
__attribute__((noinline)) static int back(int8_t a, uint32_t b, int64_t c) {
    return a == -5 && b == 4000000001u && c == -3 ? 77 : 1;
}
__attribute__((noinline)) static int64_t many(int a, int b, int c, int d, int e, int f, int g, int h, int8_t i, uint32_t j) {
    return a + b * 10 + c * 100 + d * 1000 + e * 10000 + f * 100000 + g * 1000000 + h * 10000000 + (int64_t)i * 100000000 + (int64_t)j * 1000000000;
}
int driver(void) {
    int failed = narrow(-1, 200, -300, 60000, -5, 4000000000u, -7, 0x8000000000000001ull, -9, 4294967295u, -11);
    if (high_u32(0x7fffffffu) != 0x80000000u) failed |= 16;
    if ((uint64_t)high_u32(0xfffffffeu) != 0xffffffffull) failed |= 32;
    if (low_u8(-1) != 255) failed |= 64;
    if (low_i8(255) != -1) failed |= 128;
    if (calls_back(back, 5) != 77) failed |= 256;
    if (calls_back_many(many, 2) != many(2, 3, 4, 5, 6, 7, 8, 9, -2, 4000000000u)) failed |= 512;
    return failed;
}
"#;
    let (Some(clang), Some(lld)) = (find_clang(), find_lld()) else {
        eprintln!("skipping ABI interop: clang or ld.lld not found");
        return;
    };
    let dir = std::env::temp_dir().join(format!("fission-native-abi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("caller.c"), caller).expect("write caller");
    for isa in Isa::ALL {
        let flags: &[&str] = match isa {
            Isa::Riscv64 => &[
                "--target=riscv64-unknown-elf",
                "-march=rv64i",
                "-mabi=lp64",
                "-mcmodel=medany",
                "-mno-relax",
            ],
            Isa::Aarch64 => &["--target=aarch64-unknown-elf", "-mgeneral-regs-only"],
        };
        std::fs::write(dir.join("ours.o"), object(ours, isa)).expect("write object");
        let compiled = Command::new(&clang)
            .args(flags)
            .args(["-O1", "-ffreestanding", "-fno-builtin", "-c", "caller.c"])
            .current_dir(&dir)
            .output()
            .expect("run clang");
        assert!(
            compiled.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let linked = Command::new(&lld)
            .args(["-e", "driver", "--image-base=0x10000", "-o", "linked"])
            .args(["caller.o", "ours.o"])
            .current_dir(&dir)
            .output()
            .expect("run ld.lld");
        assert!(
            linked.status.success(),
            "ld.lld: {}",
            String::from_utf8_lossy(&linked.stderr)
        );
        let elf = std::fs::read(dir.join("linked")).expect("read executable");
        let mut machine = Machine::new(isa, Image::load_executable(&elf));
        let failed = machine.call("driver", &[]).map_err(|s| s.detail);
        assert_eq!(failed.map(|v| v as i32), Ok(0), "{isa:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn find_lld() -> Option<std::path::PathBuf> {
    ["ld.lld", "/opt/homebrew/bin/ld.lld"]
        .into_iter()
        .map(std::path::PathBuf::from)
        .find(|path| {
            Command::new(path)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
}

fn find_llvm_objdump() -> Option<std::path::PathBuf> {
    ["llvm-objdump", "/opt/homebrew/opt/llvm/bin/llvm-objdump"]
        .into_iter()
        .map(std::path::PathBuf::from)
        .find(|path| {
            Command::new(path)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
}

/// `(address, mnemonic)` of each instruction `llvm-objdump` reads in `.text`.
fn objdump(tool: &std::path::Path, object: &std::path::Path, isa: Isa) -> Vec<(u64, String)> {
    let mut command = Command::new(tool);
    command.args(["-d", "--no-show-raw-insn"]);
    if isa == Isa::Riscv64 {
        command.args(["-M", "no-aliases"]);
    }
    let out = command.arg(object).output().expect("run llvm-objdump");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .lines()
        .filter_map(|line| {
            let (address, rest) = line.trim_start().split_once(':')?;
            let address = u64::from_str_radix(address, 16).ok()?;
            Some((address, rest.split_whitespace().next()?.to_string()))
        })
        .collect()
}

/// Names SLEIGH gives an encoding that `llvm-objdump` prints under another.
const OTHER_NAMES: [(&str, &str); 9] = [
    // RISC-V pseudo-instructions, which `no-aliases` prints as the base form.
    ("nop", "addi"),
    ("mv", "addi"),
    ("li", "addi"),
    ("j", "jal"),
    ("jr", "jalr"),
    ("ret", "jalr"),
    ("not", "xori"),
    ("neg", "sub"),
    ("sext.w", "addiw"),
];

/// A second decoder reads every word the backends emit as the instruction
/// SLEIGH reads it as.
#[test]
fn llvm_objdump_reads_every_emitted_instruction() {
    let Some(tool) = find_llvm_objdump() else {
        eprintln!("skipping the objdump differential: llvm-objdump not found");
        return;
    };
    let dir = std::env::temp_dir().join(format!("fission-native-objdump-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    for isa in Isa::ALL {
        let language = match isa {
            Isa::Riscv64 => "RISCV:LE:64:default",
            Isa::Aarch64 => "AARCH64:LE:64:v8A",
        };
        let sleigh = RuntimeSleighFrontend::new_for_language(language).expect("frontend");
        let bytes = object(CONTROL_CORPUS, isa);
        let path = dir.join(format!("{}.o", isa.target()));
        std::fs::write(&path, &bytes).expect("write object");
        let theirs = objdump(&tool, &path, isa);
        let text = Image::text_of_object(&bytes);
        assert_eq!(theirs.len(), text.len() / 4, "{}", isa.target());

        let mut differ = std::collections::BTreeMap::new();
        for (address, theirs) in theirs {
            let offset = address as usize;
            let ours = sleigh
                .decode_single_no_pcode(&text[offset..offset + 4], address, None)
                .unwrap_or_else(|e| panic!("{} at {address:#x}: {e}", isa.target()))
                .mnemonic;
            if ours != theirs && !OTHER_NAMES.contains(&(ours.as_str(), theirs.as_str())) {
                differ.entry((ours, theirs)).or_insert(address);
            }
        }
        assert!(
            differ.is_empty(),
            "{}: (SLEIGH, objdump) names and where first: {differ:x?}",
            isa.target()
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// The caller and the helper must agree even when the helper is called
/// in isolation, with only the standard scalar return register observed.
#[test]
fn rv64_integer_helpers_return_the_requested_scalar_in_a0() {
    for (ty, op, args, expected) in [
        ("uint64_t", "%", [23, 5], 3),
        ("uint64_t", "/", [23, 5], 4),
        ("int64_t", "%", [-23, 5], -3),
        ("int64_t", "/", [23, -5], -4),
    ] {
        let source = format!("{ty} result({ty} x, {ty} y) {{ return x {op} y; }}");
        let image = Image::link_object(&object(&source, Isa::Riscv64));
        let helpers: Vec<_> = image
            .symbols
            .keys()
            .filter(|name| name.starts_with(".Lfission_"))
            .cloned()
            .collect();
        assert_eq!(helpers.len(), 1, "{source}: {helpers:?}");
        let mut machine = Machine::new(Isa::Riscv64, image);
        assert_eq!(
            machine.call("result", &args).unwrap() as i64,
            expected,
            "{source}"
        );
        assert_eq!(
            machine.call(&helpers[0], &args).unwrap() as i64,
            expected,
            "{source}: {} scalar ABI",
            helpers[0]
        );
    }
}
