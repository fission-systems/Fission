//! A C float-to-integer cast on RISC-V (`fcvt.{w,wu,l,lu}.{s,d}` with `rtz`)
//! decompiles as a cast: the saturation the architecture specifies for an
//! out-of-range value is the emulator's conversion rule, not code in the output.
//! Where the program converts nothing, neither does the output.

use serde_json::Value;
use std::process::Command;

/// The decompiled text of a raw RV64 image holding one function.
fn decompile(name: &str, bytes: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-rvcast-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let blob = dir.join("blob.bin");
    std::fs::write(&blob, bytes).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", "RISCV:LE:64:default", "--base", "0x1000"])
        .args(["decomp", blob.to_str().unwrap(), "--addr", "0x1000"])
        .args(["--json", "--no-db"])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "{name} decomp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).expect("decomp json");
    let entry = body
        .as_array()
        .and_then(|rows| rows.first())
        .unwrap_or(&body);
    entry["code"].as_str().expect("code").to_string()
}

#[test]
fn riscv_rtz_float_conversions_decompile_as_casts() {
    // One function each, `rtz` throughout; the text the cast must print as.
    let cases: [(&str, &[u32], &str); 4] = [
        // fcvt.w.d a0, fa0
        ("w_d", &[0xc205_1553], "(long long)(int)"),
        // fld fa5, 0(a0); fcvt.w.d a0, fa5
        ("w_d_load", &[0x0005_3787, 0xc207_9553], "(int)*(double *)"),
        // fld fa5, 0(a0); fcvt.l.d a0, fa5
        (
            "l_d_load",
            &[0x0005_3787, 0xc227_9553],
            "(long long)*(double *)",
        ),
        // fld fa5, 0(a1); fcvt.wu.d a1, fa5; sw a1, 0(a0)
        (
            "wu_d_store",
            &[0x0005_b787, 0xc217_95d3, 0x00b5_2023],
            "(uint)*(double *)",
        ),
    ];
    for (name, insns, cast) in cases {
        let bytes: Vec<u8> = insns
            .iter()
            .chain(&[0x0000_8067]) // ret
            .flat_map(|insn| insn.to_le_bytes())
            .collect();
        let code = decompile(name, &bytes);
        assert!(code.contains(cast), "{name}: no `{cast}`:\n{code}");
        // No range tests around the conversion, and no user operation for it.
        for leak in [
            "&&",
            "2147483648",
            "4294967296",
            "9223372036854",
            "float_to_unsigned",
        ] {
            assert!(!code.contains(leak), "{name}: `{leak}` in:\n{code}");
        }
    }
}

/// A single-precision operand is read through a copy of the low half of its
/// register. `(uint)` on that read was a view of the bytes in p-code and is a
/// conversion of the number in C.
#[test]
fn riscv_single_precision_operands_are_not_converted_to_integers() {
    // One function each, and the operations it must print.
    let cases: [(&str, &[u32], &[&str]); 5] = [
        // fmin.s fa0, fa0, fa1
        ("min_s", &[0x28b5_0553], &["if (fa1 < ", "if (fa1 == "]),
        // fmax.s fa0, fa0, fa1
        ("max_s", &[0x28b5_1553], &[" < fa1)", "if (fa1 == "]),
        // flt.s a0, fa1, fa0
        ("lt_s", &[0xa0a5_9553], &["return fa1 < fa0;"]),
        // flw fa4, 0(a0); flw fa5, 0(a1); flt.s a0, fa5, fa4
        (
            "lt_s_load",
            &[0x0005_2707, 0x0005_a787, 0xa0e7_9553],
            &["return *(float *)(a1) < *(float *)(a0);"],
        ),
        // fadd.s fa5, fa0, fa1; flt.s a0, fa5, fa0
        (
            "lt_s_sum",
            &[0x00b5_77d3, 0xa0a7_9553],
            &["return fa0 + fa1 < fa0;"],
        ),
    ];
    for (name, insns, texts) in cases {
        let bytes: Vec<u8> = insns
            .iter()
            .chain(&[0x0000_8067]) // ret
            .flat_map(|insn| insn.to_le_bytes())
            .collect();
        let code = decompile(name, &bytes);
        for text in texts {
            assert!(code.contains(text), "{name}: no `{text}`:\n{code}");
        }
    }
}

/// `fmv.s` and `fsw` move the number through the same kind of copy. A `(uint)`
/// there returned `min(0.5, 2.0)` as 0.
#[test]
fn riscv_single_precision_moves_are_not_converted_to_integers() {
    let cases: [(&str, &[u32], &str); 2] = [
        // fmv.s fa5, fa0; fmv.s fa0, fa1; flt.s a5, fa5, fa1; beqz a5, .+8; fmv.s fa0, fa5
        (
            "min_moves",
            &[
                0x20a5_07d3,
                0x20b5_8553,
                0xa0b7_97d3,
                0x0007_8463,
                0x20f7_8553,
            ],
            " = fa1;",
        ),
        // fadd.s fa0, fa0, fa0; fsw fa0, 0(a0)
        (
            "store_sum",
            &[0x00a5_7553, 0x00a5_2027],
            "*(float *)(a0) = ",
        ),
    ];
    for (name, insns, text) in cases {
        let bytes: Vec<u8> = insns
            .iter()
            .chain(&[0x0000_8067]) // ret
            .flat_map(|insn| insn.to_le_bytes())
            .collect();
        let code = decompile(name, &bytes);
        assert!(!code.contains("(uint)"), "{name}: `(uint)` in:\n{code}");
        assert!(code.contains(text), "{name}: no `{text}`:\n{code}");
    }
}
