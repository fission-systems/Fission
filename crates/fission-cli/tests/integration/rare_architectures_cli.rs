//! CLI regression tests across non-x86/non-ARM rare architectures using raw images.
//! Pins fixes for x86 register map pollution, MIPS/SPARC delay slots, compiler spec
//! auto-selection, big-endian sub-register naming, and raw decompilation.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const X86_LEAK_REGS: &[&str] = &[
    "rax", "rcx", "rdi", "rsi", "rsp", "rbp", "eax", "ecx", "esp", "ebp",
];

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn write_blob(test_name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fission-rare-{}-{test_name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("blob.bin");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn contains_word_token(code: &str, word: &str) -> bool {
    code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

fn assert_disasm_and_decomp(name: &str, lang: &str, base: &str, bytes: &[u8]) -> String {
    let safe_name = name.replace([':', '/', '-'], "_");
    let blob = write_blob(&safe_name, bytes);

    let disasm = run(&[
        "--language",
        lang,
        "--base",
        base,
        "disasm",
        blob.to_str().unwrap(),
        "--addr",
        base,
        "-n",
        "4",
        "--json",
        "--no-db",
    ]);
    assert!(
        disasm.status.success(),
        "{lang} disasm failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&disasm.stdout),
        String::from_utf8_lossy(&disasm.stderr)
    );
    let rows: Value = serde_json::from_slice(&disasm.stdout).expect("disasm json");
    let insns = rows.as_array().expect("disasm array");
    assert!(
        !insns.is_empty(),
        "{lang} produced no disassembled instructions"
    );

    let decomp = run(&[
        "--language",
        lang,
        "--base",
        base,
        "decomp",
        blob.to_str().unwrap(),
        "--addr",
        base,
        "--json",
        "--no-db",
    ]);
    assert!(
        decomp.status.success(),
        "{lang} decomp failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&decomp.stdout),
        String::from_utf8_lossy(&decomp.stderr)
    );
    let body: Value = serde_json::from_slice(&decomp.stdout).expect("decomp json");
    let entry = body
        .as_array()
        .and_then(|rows| rows.first())
        .unwrap_or(&body);
    let code = entry["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{lang} missing decomp code string in {body:?}"))
        .to_string();
    assert!(!code.trim().is_empty(), "{lang} decomp produced empty code");

    for x86_reg in X86_LEAK_REGS {
        assert!(
            !contains_word_token(&code, x86_reg),
            "{lang} leaked x86 register `{x86_reg}` in decompiled code:\n{code}"
        );
    }
    code
}

#[test]
fn rare_architectures_disassemble_and_decompile_without_x86_register_leakage() {
    let cases: &[(&str, &str, &str, &[u8])] = &[
        (
            "6502",
            "6502:LE:16:default",
            "0x1000",
            &[0x18, 0x69, 0x05, 0x60],
        ),
        (
            "68000",
            "68000:BE:32:default",
            "0x1000",
            &[0xd0, 0x81, 0x4e, 0x75],
        ),
        ("8051", "8051:BE:16:default", "0x1000", &[0x29, 0x22]),
        ("8085", "8085:LE:16:default", "0x1000", &[0x80, 0xc9]),
        ("z80", "z80:LE:16:default", "0x1000", &[0x80, 0xc9]),
        (
            "avr8",
            "avr8:LE:16:default",
            "0x1000",
            &[0x86, 0x0f, 0x97, 0x1f, 0x08, 0x95],
        ),
        (
            "avr32",
            "avr32:BE:32:default",
            "0x1000",
            &[0x16, 0x0c, 0x5e, 0xfc],
        ),
        (
            "msp430",
            "TI_MSP430:LE:16:default",
            "0x1000",
            &[0x0c, 0x5d, 0x30, 0x41],
        ),
        (
            "superh4",
            "SuperH4:LE:32:default",
            "0x1000",
            &[0x5c, 0x30, 0x0b, 0x00, 0x09, 0x00],
        ),
        (
            "parisc",
            "pa-risc:BE:32:default",
            "0x1000",
            &[
                0x0b, 0x3a, 0x06, 0x1c, 0xe8, 0x40, 0xc0, 0x00, 0x08, 0x00, 0x02, 0x40,
            ],
        ),
        (
            "xtensa",
            "Xtensa:LE:32:default",
            "0x1000",
            &[0x2a, 0x23, 0x0d, 0xf0],
        ),
        (
            "dalvik",
            "Dalvik:LE:32:default",
            "0x1000",
            &[0x90, 0x00, 0x01, 0x02, 0x0f, 0x00],
        ),
        (
            "hexagon",
            "Hexagon:LE:32:default",
            "0x1000",
            &[
                0x00, 0x40, 0x01, 0xf3, 0x00, 0xc0, 0x9f, 0x52, 0x00, 0x40, 0x00, 0x7f, 0x00, 0xc0,
                0x00, 0x7f,
            ],
        ),
        (
            "tricore",
            "tricore:LE:32:default",
            "0x1000",
            &[0x42, 0x54, 0x00, 0x90],
        ),
        (
            "v850",
            "V850:LE:32:default",
            "0x1000",
            &[0xc7, 0x01, 0x7f, 0x00],
        ),
        (
            "hcs08",
            "HCS08:BE:16:default",
            "0x1000",
            &[0xab, 0x05, 0x81],
        ),
        (
            "hcs12",
            "HCS-12:BE:24:default",
            "0x1000",
            &[0x8b, 0x05, 0x3d],
        ),
    ];

    for &(name, lang, base, bytes) in cases {
        let _code = assert_disasm_and_decomp(name, lang, base, bytes);
    }
}

#[test]
fn two_operand_add_functions_do_not_collapse_across_rare_abis() {
    let cases: &[(&str, &str, &str, &[u8])] = &[
        (
            "riscv64_add2",
            "RISCV:LE:64:default",
            "0x100000",
            &[0x2d, 0x9d, 0x82, 0x80],
        ),
        (
            "riscv32_add2",
            "RISCV:LE:32:default",
            "0x100000",
            &[0x33, 0x85, 0xa5, 0x00, 0x67, 0x80, 0x00, 0x00],
        ),
        (
            "sparc64_add2",
            "sparc:BE:64:default",
            "0x100000",
            &[
                0x90, 0x02, 0x40, 0x08, 0x81, 0xc3, 0xe0, 0x08, 0x91, 0x3a, 0x20, 0x00,
            ],
        ),
        (
            "sparc32_add2",
            "sparc:BE:32:default",
            "0x100000",
            &[0x81, 0xc3, 0xe0, 0x08, 0x90, 0x02, 0x40, 0x08],
        ),
        (
            "mips32be_add2",
            "MIPS:BE:32:default",
            "0x100000",
            &[0x03, 0xe0, 0x00, 0x08, 0x00, 0xa4, 0x10, 0x21],
        ),
        (
            "mips64le_add2",
            "MIPS:LE:64:default",
            "0x100000",
            &[0x08, 0x00, 0xe0, 0x03, 0x21, 0x10, 0xa4, 0x00],
        ),
        (
            "ebpf_le_add2",
            "eBPF:LE:64:default",
            "0x100000",
            &[
                0xbc, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x10, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
        ),
        (
            "ebpf_be_add2",
            "eBPF:BE:64:default",
            "0x100000",
            &[
                0xbc, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
        ),
    ];

    for &(name, lang, base, bytes) in cases {
        let code = assert_disasm_and_decomp(name, lang, base, bytes);
        assert!(
            code.contains('+'),
            "{name} ({lang}) lost the two-operand addition:\n{code}"
        );
        assert!(
            !code.contains("<< 1"),
            "{name} ({lang}) collapsed a + b into `<< 1`:\n{code}"
        );
    }
}

/// VIS `faligndata` stays an operation that names GSR. As p-code it is a logical
/// right shift of the second doubleword, which the printer writes as `>>` on a
/// signed value, so the printed C smeared the sign bit over the first doubleword.
#[test]
fn sparc_faligndata_is_printed_as_an_operation_on_gsr() {
    // alignaddr %o1,%g0,%o3; ldd [%o3],%f0; ldd [%o3+8],%f2;
    // faligndata %f0,%f2,%f4; retl; std %f4,[%o0]
    let code = assert_disasm_and_decomp(
        "sparc64_faligndata",
        "sparc:BE:64:default",
        "0x1000",
        &[
            0x97, 0xb2, 0x43, 0x00, 0xc1, 0x1a, 0xc0, 0x00, 0xc5, 0x1a, 0xe0, 0x08, 0x89, 0xb0,
            0x09, 0x02, 0x81, 0xc3, 0xe0, 0x08, 0xc9, 0x3a, 0x00, 0x00,
        ],
    );
    let operands = code
        .lines()
        .filter(|line| !line.trim_start().starts_with("extern "))
        .find_map(|line| line.split_once("faligndata(").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("no faligndata operation:\n{code}"));
    // The two doublewords and GSR.
    assert_eq!(operands.matches(", ").count(), 2, "{code}");
    assert!(!code.contains(">>"), "{code}");
}
