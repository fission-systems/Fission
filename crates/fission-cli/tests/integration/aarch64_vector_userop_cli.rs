//! AArch64 conversions and saturating absolute values decompile to the value
//! they store: one operation on the whole operand, never a lane-by-lane lift
//! the decompiler cannot put back together.

use std::collections::HashMap;
use std::process::Command;

const RET: u32 = 0xd65f_03c0;
const LDR_Q1_X1: u32 = 0x3dc0_0021;
const LDR_D1_X1: u32 = 0xfd40_0021;
const LDR_S1_X1: u32 = 0xbd40_0021;
const LDR_H1_X1: u32 = 0x7d40_0021;
const STR_Q0_X0: u32 = 0x3d80_0000;
const STR_D0_X0: u32 = 0xfd00_0000;
const STR_S0_X0: u32 = 0xbd00_0000;
const STR_H0_X0: u32 = 0x7d00_0000;

/// `code` of the function `words` decompiled at its entry.
fn decompile(test: &str, words: &[u32]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-a64vec-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let blob = dir.join("blob.bin");
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    std::fs::write(&blob, bytes).expect("write blob");
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", "AARCH64:LE:64:v8A", "--base", "0x1000"])
        .arg("decomp")
        .arg(&blob)
        .args(["--addr", "0x1000", "--no-db"])
        .current_dir(&dir)
        .output()
        .expect("run fission_cli");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The value `code` stores through `x0`, with its temporaries written out.
fn stored_value(code: &str) -> Option<String> {
    let mut temporaries: HashMap<&str, String> = HashMap::new();
    let mut stored = None;
    for line in code.lines().map(str::trim) {
        let Some((target, value)) = line
            .strip_suffix(';')
            .and_then(|statement| statement.split_once(" = "))
        else {
            continue;
        };
        let value = value
            .split_inclusive(|c: char| !c.is_ascii_alphanumeric())
            .map(|token| {
                let name = token.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
                match temporaries.get(name) {
                    Some(definition) => format!("{definition}{}", &token[name.len()..]),
                    None => token.to_string(),
                }
            })
            .collect::<String>();
        if target.ends_with("(x0)") {
            stored = Some(value);
        } else {
            temporaries.insert(target, value);
        }
    }
    stored
}

/// `op` between a load of its source and a store of its destination must
/// store `expected`.
fn check(cases: &[(u32, &str, [u32; 2], &str)]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|&(op, text, [load, store], expected)| {
            let name = text.replace(|c: char| !c.is_ascii_alphanumeric(), "");
            let code = decompile(&name, &[load, op, store, RET]);
            (stored_value(&code).as_deref() != Some(expected))
                .then(|| format!("{text}: want `{expected}` stored, got:\n{code}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} outputs are wrong:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

const Q: [u32; 2] = [LDR_Q1_X1, STR_Q0_X0];
const SRC_Q: &str = "*(undefined16 *)(x1)";

#[test]
fn a_128_bit_vector_form_stores_one_operation_on_the_whole_register() {
    let call = |op: &str, operands: &str| format!("{op}({SRC_Q}{operands})");
    let cases = [
        (0x4e21_d820, "scvtf v0.4s, v1.4s", call("NEON_scvtf", ", 4")),
        (0x6e61_d820, "ucvtf v0.2d, v1.2d", call("NEON_ucvtf", ", 8")),
        (
            0x4f3d_e420,
            "scvtf v0.4s, v1.4s, #3",
            call("NEON_scvtf", ", 3, 4"),
        ),
        (
            0x6f7d_e420,
            "ucvtf v0.2d, v1.2d, #3",
            call("NEON_ucvtf", ", 3, 8"),
        ),
        (
            0x4f1d_e420,
            "scvtf v0.8h, v1.8h, #3",
            call("NEON_scvtf", ", 3, 2"),
        ),
        (
            0x4e20_7820,
            "sqabs v0.16b, v1.16b",
            call("NEON_sqabs", ", 1"),
        ),
        (0x4ea0_7820, "sqabs v0.4s, v1.4s", call("NEON_sqabs", ", 4")),
        (0x4ee0_7820, "sqabs v0.2d, v1.2d", call("NEON_sqabs", ", 8")),
    ];
    let cases: Vec<_> = cases
        .iter()
        .map(|(op, text, expected)| (*op, *text, Q, expected.as_str()))
        .collect();
    check(&cases);
}

#[test]
fn a_64_bit_vector_form_stores_the_zero_extended_operation() {
    let call = |op: &str, operands: &str| {
        format!("(unsigned __int128){op}((unsigned long long){SRC_Q}{operands})")
    };
    let cases = [
        (0x0e21_d820, "scvtf v0.2s, v1.2s", call("NEON_scvtf", ", 4")),
        (0x2e79_d820, "ucvtf v0.4h, v1.4h", call("NEON_ucvtf", ", 2")),
        // `.4H` and `.8H` shift by `fbits`, not `fbits + 16`.
        (
            0x0f1d_e420,
            "scvtf v0.4h, v1.4h, #3",
            call("NEON_scvtf", ", 3, 2"),
        ),
        (0x0e60_7820, "sqabs v0.4h, v1.4h", call("NEON_sqabs", ", 2")),
    ];
    let cases: Vec<_> = cases
        .iter()
        .map(|(op, text, expected)| (*op, *text, Q, expected.as_str()))
        .collect();
    check(&cases);
}

#[test]
fn a_scalar_conversion_stores_the_conversion() {
    check(&[
        (
            0x7e61_d820,
            "ucvtf d0, d1",
            [LDR_D1_X1, STR_D0_X0],
            "NEON_ucvtf(*(unsigned long long *)(x1))",
        ),
        (
            0x7e21_d820,
            "ucvtf s0, s1",
            [LDR_S1_X1, STR_S0_X0],
            "NEON_ucvtf(*(uint *)(x1))",
        ),
        (
            0x7e79_d820,
            "ucvtf h0, h1",
            [LDR_H1_X1, STR_H0_X0],
            "NEON_ucvtf(*(ushort *)(x1))",
        ),
        (
            0x5f3d_e420,
            "scvtf s0, s1, #3",
            [LDR_S1_X1, STR_S0_X0],
            "NEON_scvtf(*(uint *)(x1), 3)",
        ),
        (
            0x7f7e_e420,
            "ucvtf d0, d1, #2",
            [LDR_D1_X1, STR_D0_X0],
            "NEON_ucvtf(*(unsigned long long *)(x1), 2)",
        ),
        (
            0x5f1d_e420,
            "scvtf h0, h1, #3",
            [LDR_H1_X1, STR_H0_X0],
            "NEON_scvtf(*(ushort *)(x1), 3)",
        ),
    ]);
}
