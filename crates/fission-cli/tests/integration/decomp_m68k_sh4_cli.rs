//! Compiled m68k and SuperH-4 code reads as its source: the user operations and
//! condition-code registers that model the instructions exactly for the emulator
//! (rounding by FPCR, a divide that keeps its operands on overflow, the exchange
//! of the SH-4 register banks) do not reach the output, and an instruction in a
//! delay slot runs once.

use serde_json::Value;
use std::process::Command;

const M68K: &str = "68000:BE:32:default";
const SH4: &str = "SuperH4:LE:32:default";

/// The decompiled text of a raw image holding one function.
fn decompile(language: &str, name: &str, bytes: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-m68k-sh4-{}-{name}", std::process::id()));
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

fn decompile_sh4(name: &str, insns: &[u16]) -> String {
    let bytes: Vec<u8> = insns.iter().flat_map(|insn| insn.to_le_bytes()).collect();
    decompile(SH4, name, &bytes)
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
fn compiled_m68k_functions_decompile_to_their_source() {
    // GCC's code for one C function each, and what its text must contain.
    let cases: [(&str, &[u16], &[&str]); 8] = [
        // int f(double a) { return a; }: fintrz.d 4(sp),fp0; fmove.l fp0,d0
        (
            "double_to_int",
            &[0xf22f, 0x5403, 0x0004, 0xf200, 0x6000],
            &["int entry(double a1)", "return (int)(long double)a1;"],
        ),
        // The same on a 68040, which has no fintrz: FPCR rounds toward zero around fmove.l.
        (
            "double_to_int_by_fpcr",
            &[
                0x2f02, 0xf22f, 0x5444, 0x0008, 0xf201, 0xb000, 0x7410, 0x8481, 0x0242, 0xffdf,
                0xf202, 0x9000, 0xf200, 0x6000, 0xf201, 0x9000, 0x241f,
            ],
            &["int entry(double a1)", "return (int)"],
        ),
        // int f(int a, .., int f, unsigned x) { return a + f + __builtin_clz(x); }:
        // bfffo 28(sp){0:32},d0; move.l 4(sp),d1; add.l 24(sp),d1; add.l d1,d0
        (
            "leading_zeros_of_a_stack_parameter",
            &[
                0xedef, 0x0000, 0x001c, 0x222f, 0x0004, 0xd2af, 0x0018, 0xd081,
            ],
            &["a7)", "__lzcnt(a7)"],
        ),
        // int f(int a, int b, int *r) { *r = a % b; return a / b; }: divsl.l 8(sp),d1:d0
        (
            "quotient_and_remainder",
            &[
                0x202f, 0x0004, 0x4c6f, 0x0801, 0x0008, 0x206f, 0x000c, 0x2081,
            ],
            &["*a3 = a1 % a2;", "return a1 / a2;"],
        ),
        // int f(double a) { return a != a; }: fcmp.x fp0,fp0; fsne d0
        (
            "is_a_nan",
            &[
                0xf22f, 0x5400, 0x0004, 0xf200, 0x0038, 0xf240, 0x000e, 0x49c0, 0x4480,
            ],
            &["int entry(double a1)", "__isnan((long double)a1)"],
        ),
        // int f(double a, double b) { return a < b; }: fcmp.d 12(sp),fp0; fslt d0
        (
            "less_than",
            &[
                0xf22f, 0x5400, 0x0004, 0xf22f, 0x5438, 0x000c, 0xf240, 0x0014, 0x49c0, 0x4480,
            ],
            &["int entry(double a1", "(long double)a1 < (long double)"],
        ),
        // long double f(long double a, long double b) { return a + b; }, 12 bytes each:
        // fmove.x 4(sp),fp0; fadd.x 16(sp),fp0
        (
            "extended_sum",
            &[0xf22f, 0x4800, 0x0004, 0xf22f, 0x4822, 0x0010],
            &["long double entry(long double a1", "return a1 + a"],
        ),
        // unsigned f(unsigned *p) { return *p >> 16 & 2047; }: bfextu (a0){5:11},d0
        (
            "bit_field",
            &[0x206f, 0x0004, 0xe9d0, 0x014b],
            &["<< 5) / 2097152"],
        ),
    ];
    for (name, insns, wanted) in cases {
        let bytes: Vec<u8> = insns
            .iter()
            .chain(&[0x4e75]) // rts
            .flat_map(|insn| insn.to_be_bytes())
            .collect();
        let code = decompile(M68K, name, &bytes);
        check(
            name,
            &code,
            wanted,
            &[
                "round_to_integral",
                "__m68k_fround",
                "division_result",
                "fpcr",
                "void entry",
                "long long",
            ],
        );
    }
}

#[test]
fn sh4_code_that_loads_fpscr_reads_one_register_bank() {
    // float f(float a, float b) { return a + b; } where the default precision is
    // double: sts fpscr,r1; mov #8,r2; shll16 r2; xor r2,r1; lds r1,fpscr;
    // fmov fr5,fr0; fadd fr4,fr0; xor r2,r1; lds r1,fpscr
    let switched = [
        0x016a, 0xe208, 0x4228, 0x212a, 0x416a, 0xf05c, 0xf040, 0x212a, 0x416a,
    ];
    // fmov fr5,fr0; lds.l @r1+,fpscr; fadd fr4,fr0
    let loaded = [0xf05c, 0x4166, 0xf040];
    for (name, insns) in [("switched", &switched[..]), ("loaded", &loaded[..])] {
        let insns = [insns, &[0x000b, 0x0009]].concat(); // rts; nop
        let code = decompile_sh4(name, &insns);
        // The other bank (`xd0`, ..) and pairs that hold an exchange do not appear.
        check(
            name,
            &code,
            &["float entry(", " + fr4"],
            &["exchangeFPRbanks", "swapFPRbanks", " = xd", "dr4 ="],
        );
    }
}

/// GCC returns `-b` with the negation in the delay slot of `rts`. The end of that
/// instruction is the return, not the load of its target, from where the negation would
/// run again.
#[test]
fn an_sh4_delay_slot_with_two_precisions_runs_once() {
    let [fmov, rts, fneg, nop] = [0xf05c, 0x000b, 0xf04d, 0x0009];
    let in_slot = decompile_sh4("in_slot", &[fmov, rts, fneg]);
    check("in_slot", &in_slot, &["return -"], &["while", "goto"]);
    let before = decompile_sh4("before", &[fmov, fneg, rts, nop]);
    assert_eq!(in_slot, before, "the slot changes nothing");
}
