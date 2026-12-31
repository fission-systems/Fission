//! ColdFire and 32-bit PowerPC instructions whose exact p-code (flags, overflow and
//! saturation included) must still read as the arithmetic GCC compiled them from.

use serde_json::Value;
use std::process::Command;

const COLDFIRE: &str = "68000:BE:32:Coldfire";
const PPC: &str = "PowerPC:BE:32:default";

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Runs `fission_cli` on a raw image holding one function at 0x1000.
fn cli(language: &str, name: &str, hex: &str, command: &[&str]) -> Value {
    let dir = std::env::temp_dir().join(format!("fission-cf-ppc-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let blob = dir.join("blob.bin");
    std::fs::write(&blob, bytes(hex)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", language, "--base", "0x1000", command[0]])
        .arg(&blob)
        .args(&command[1..])
        .args(["--addr", "0x1000", "--json"])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "{name} {command:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("json")
}

/// The decompiled text of one function.
fn decompile(language: &str, name: &str, hex: &str) -> String {
    let body = cli(language, name, hex, &["decomp", "--no-db"]);
    let entry = body
        .as_array()
        .and_then(|rows| rows.first())
        .unwrap_or(&body);
    entry["code"].as_str().expect("code").to_string()
}

/// Checks that the text has every string of `wanted` and none of `leaks`.
fn check(name: &str, code: &str, wanted: &[&str], leaks: &[&str]) {
    for text in wanted {
        assert!(code.contains(text), "{name}: no `{text}`:\n{code}");
    }
    for text in leaks {
        assert!(!code.contains(text), "{name}: `{text}` in:\n{code}");
    }
}

#[test]
fn coldfire_division_reads_as_quotient_and_remainder() {
    // m68k-linux-gnu-gcc -mcpu=5475 -O2.
    let cases = [
        // int f(int a, int b, int c) { return a % b + c; }: rems.l 8(sp),d0:d1
        (
            "remainder",
            "222f00044c6f18000008d0af000c4e75",
            "a3 + a1 % a2",
        ),
        // int f(int a, int b) { return a / b * 3 + a % b; }: rems.l, then divs.l (rems.l d1:d1)
        (
            "quotient_and_remainder",
            "2f02222f00084c6f1802000c4c6f1801000c2001d080d081d082241f4e75",
            "v1 = a1 / a2;",
        ),
    ];
    for (name, hex, wanted) in cases {
        let code = decompile(COLDFIRE, name, hex);
        check(
            name,
            &code,
            &[wanted],
            &["2147483648", "4294967295", "if ("],
        );
    }
}

/// MOV3Q sets N and Z from its constant. The constant itself still folds into the
/// conditional expression it is one arm of.
#[test]
fn coldfire_mov3q_stays_an_arm_of_the_conditional() {
    // int f(int a, int b, int c) { return (a < b) | (b <= c) << 1 | ((unsigned)a < (unsigned)c) << 2
    //     | (a == c) << 3 | (a != b) << 4; }, summed, at -O0: two arms are mov3q.l.
    let code = decompile(
        COLDFIRE,
        "conditional_sum",
        "4e560000222e000cb2ae00085ec0448010007380202e0010b0ae000c6d04a540600242802040d1c1222e0008\
         202e0010b0816304a940600242802200d288202e0010b0ae0008660470086002\
         4280d280202e000cb0ae00086704701060024280d0814e5e4e75",
    );
    check("conditional_sum", &code, &["0 : 2;", "0 : 4;"], &["if ("]);
}

#[test]
fn powerpc_halfword_multiply_accumulate_reads_as_arithmetic() {
    // powerpc-linux-gnu-gcc -mcpu=440 -O2, with `c` in r3, `a` in r4 and `b` in r5. A raw image
    // has no ABI to name its parameters by.
    let cases = [
        // c + (short)a * (short)b: maclhw r3,r5,r4
        ("mac", "106523584e800020", "return v1 + (int)v3 * (int)v2;"),
        // c + (short)a * (b >> 16): macchw r3,r4,r5
        (
            "mix",
            "106429584e800020",
            "return v1 + (int)v2 * (int)(short)(v3 >> 16);",
        ),
        // c - (a >> 16) * (b >> 16): nmachhw r3,r5,r4
        (
            "nmac",
            "1065205c4e800020",
            "return v1 - (int)(short)(v3 >> 16) * (int)(short)(v2 >> 16);",
        ),
    ];
    for (name, hex, wanted) in cases {
        let code = decompile(PPC, name, hex);
        check(name, &code, &[wanted], &["lhw", "chw", "hhw", "long long"]);
    }
}

/// `gcc -mcpu=e500mc`, `e5500` and `e6500` emit `isel` in ordinary 32-bit objects, which load
/// as the default language.
#[test]
fn powerpc_default_language_has_isel() {
    // cmpw r4,r3; isellt r3,r3,r4: int max(int a, int b)
    let max = "7c0418007c63201e4e800020";
    let code = decompile(PPC, "isel_max", max);
    check("isel_max", &code, &["& 1 ? v1 : v2;"], &["if (", "reg;"]);
    // cmplw r3,r4; iselgt r3,0,r3: `RA` = 0 is the value zero, not r0.
    let zero_above = "3800004d7c0320407c60185e4e800020";
    // cmpwi r3,7; iseleq r3,r4,r5
    let select = "2c0300077c64289e4e800020";
    for (name, hex, args, expected) in [
        ("max_first", max, [9i64, -5, 0], "0x9"),
        ("max_second", max, [-5, 9, 0], "0x9"),
        ("above", zero_above, [8, 3, 0], "0x0"),
        ("not_above", zero_above, [3, 8, 0], "0x3"),
        ("equal", select, [7, 11, 22], "0xb"),
        ("not_equal", select, [6, 11, 22], "0x16"),
    ] {
        let args = args.map(|arg| format!("--arg={arg}"));
        let mut command = vec!["call"];
        command.extend(args.iter().map(String::as_str));
        let result = cli(PPC, name, hex, &command);
        assert_eq!(result["return_value"], expected, "{name}: {result}");
    }
}
