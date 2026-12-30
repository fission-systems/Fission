//! An instruction that defines a corner case C leaves open (the quotient that
//! does not fit, the sign of a NaN) decompiles as the C operator it is
//! compiled from: the corner case is the emulator's rule, not code in the
//! output.

use serde_json::Value;
use std::process::Command;

/// The decompiled text of a raw image holding one function.
fn decompile(name: &str, language: &str, bytes: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-corner-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let blob = dir.join("blob.bin");
    std::fs::write(&blob, bytes).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", language, "--base", "0x1000"])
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

fn assert_prints(name: &str, language: &str, instructions: &[u32], want: &str, leaks: &[&str]) {
    let bytes: Vec<u8> = instructions
        .iter()
        .flat_map(|instruction| instruction.to_be_bytes())
        .collect();
    let code = decompile(name, language, &bytes);
    assert!(code.contains(want), "{name}: no `{want}`:\n{code}");
    for leak in leaks {
        assert!(!code.contains(leak), "{name}: `{leak}` in:\n{code}");
    }
}

/// `return a / b;` on 32-bit SPARC, whose divides saturate (V9 A.10).
#[test]
fn a_sparc_divide_decompiles_as_a_quotient() {
    let leaks = [" ? ", "if (", "&&", "429496729", "saturating"];
    // sra %o0, 31, %g1; wr %g1, %y; nop; sdiv %o0, %o1, %o0; retl; nop
    let signed = [
        0x833a_201f,
        0x8180_6000,
        0x0100_0000,
        0x907a_0009,
        0x81c3_e008,
        0x0100_0000,
    ];
    let language = "sparc:BE:32:default";
    assert_prints("sdiv", language, &signed, " / (long long)(int)o1", &leaks);
    // wr %g0, 0, %y; nop; udiv %o0, %o1, %o0; retl; nop
    let unsigned = [
        0x8180_2000,
        0x0100_0000,
        0x9072_0009,
        0x81c3_e008,
        0x0100_0000,
    ];
    let quotient = "(unsigned long long)(uint)o0 / (unsigned long long)(uint)o1";
    assert_prints("udiv", language, &unsigned, quotient, &leaks);
}

/// `return -(a * b + c);` on PowerPC, whose negation spares a NaN (Power ISA
/// 4.6.6.2). It is a double, not the bits of one.
#[test]
fn a_powerpc_negated_multiply_add_decompiles_as_a_negation() {
    let leaks = ["^", "isnan", "negate", "unsigned long long entry"];
    // fnmadd f1, f1, f2, f3; blr
    let double = [0xfc21_18be, 0x4e80_0020];
    // fnmadds f1, f1, f2, f3; blr
    let single = [0xec21_18be, 0x4e80_0020];
    for language in ["PowerPC:BE:32:default", "PowerPC:BE:64:default"] {
        assert_prints("fnmadd", language, &double, "return -(", &leaks);
        assert_prints(
            "fnmadds",
            language,
            &single,
            "return -(double)(float)(",
            &leaks,
        );
    }
}
