//! Instructions of the smaller ISAs that the default decompiler output once dropped, doubled or
//! printed as a user operation. Each function is a few instructions, assembled by GNU as, in a raw
//! image at 0x8000; a `ret` before it keeps it from being the image's entry point.
use std::process::Command;

const BASE: u64 = 0x8000;

/// The body of the function `code`, one trimmed line after another. `ret` is a function of its own.
fn decompile(test: &str, language: &str, ret: &[u8], code: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    let image = dir.join("code.bin");
    std::fs::write(&image, [ret, code].concat()).expect("write the image");
    let address = format!("0x{:x}", BASE + ret.len() as u64);
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--no-db", "--language", language])
        .args(["--base", &format!("0x{BASE:x}"), "decomp"])
        .arg(&image)
        .args(["--addr", &address, "--no-header", "--no-warnings"])
        .env_remove("FISSION_CONTRACT")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    let code = String::from_utf8(output.stdout).expect("utf8");
    let start = code.rfind("\n{").expect("a function body");
    let lines: Vec<_> = code[start..].lines().map(str::trim).collect();
    lines.join(" ")
}

const CORTEX_M: [&str; 2] = ["ARM:LE:32:Cortex", "ARM:LE:32:v8-m"];
/// `bx lr`
const BX_LR: &[u8] = &[0x70, 0x47];

/// `msr primask, r0` and `msr faultmask, r0` mask or unmask by bit 0, and do nothing when
/// unprivileged.
#[test]
fn a_cortex_m_mask_write_masks_or_unmasks_but_never_both() {
    let primask = [0x80, 0xf3, 0x10, 0x88, 0x70, 0x47];
    let faultmask = [0x80, 0xf3, 0x13, 0x88, 0x70, 0x47];
    for language in CORTEX_M {
        for (code, line) in [(primask, "IRQ"), (faultmask, "FIQ")] {
            let code = decompile("mask-write", language, BX_LR, &code);
            let mask = format!("{{ disable{line}interrupts(); }}");
            let unmask = format!("{{ enable{line}interrupts(); }}");
            assert!(
                code.contains(&format!("if (a1 & 1) {mask} else {unmask}"))
                    || code.contains(&format!("if (!(a1 & 1)) {unmask} else {mask}")),
                "{language}: {code}"
            );
            let guard = code.find("isCurrentModePrivileged()").expect("the guard");
            assert!(guard < code.find("a1 & 1").unwrap(), "{language}: {code}");
        }
    }
}

/// The FPv5 conversions and `vmls.f32 s0, s1, s2` are arithmetic, not user operations.
#[test]
fn a_cortex_m_conversion_and_a_multiply_subtract_are_expressions() {
    // vcvt.u32.f32 s0, s0 or vcvt.u32.f64 s0, d0; vmov r0, s0; bx lr
    let from_float = [0xbc, 0xee, 0xc0, 0x0a, 0x10, 0xee, 0x10, 0x0a, 0x70, 0x47];
    let from_double = [0xbc, 0xee, 0xc0, 0x0b, 0x10, 0xee, 0x10, 0x0a, 0x70, 0x47];
    let vmls = [0x00, 0xee, 0xc1, 0x0a, 0x70, 0x47];
    for language in CORTEX_M {
        for code in [from_float, from_double] {
            let code = decompile("vcvt", language, BX_LR, &code);
            assert!(code.contains("return (uint)"), "{language}: {code}");
            assert!(!code.contains("VectorFloat"), "{language}: {code}");
        }
        let code = decompile("vmls", language, BX_LR, &vmls);
        assert!(code.contains("return a1 - a2 * a3;"), "{language}: {code}");
    }
}

/// `divu $2, $4, $5; teq $5, $0, 7; jrc $31`: Release 6 has the quotient before the divisor check,
/// which is not a call that replaces it.
#[test]
fn a_mips_r6_quotient_survives_its_divisor_check() {
    let jrc_ra = [0xd8, 0x1f, 0x00, 0x00];
    let check = [0x00, 0xa0, 0x01, 0xf4];
    for (divide, value) in [
        ([0x00, 0x85, 0x10, 0x9b], "v1 = a1 / a2;"),
        ([0x00, 0x85, 0x10, 0xda], "v1 = a1 % a2;"),
    ] {
        let code = [divide, check, jrc_ra].concat();
        let code = decompile("r6-divide", "MIPS:BE:32:R6", &jrc_ra, &code);
        assert!(code.contains("trap(7);"), "{code}");
        assert!(
            code.contains(value) && code.contains("return v1;"),
            "{code}"
        );
    }
}

/// `int sel(int c, int a, int b) { return c ? a + 1 : b - 1; }` with the selects of Release 6: the
/// `sll $2, $1, 0` before the return extends the sign of the 32-bit result.
#[test]
fn a_mips64_r6_select_returns_a_sign_extended_word() {
    let code: Vec<u8> = [
        0x24a1_0001u32, // addiu $1, $5, 1
        0x0024_0837,    // selnez $1, $1, $4
        0x24c2_ffff,    // addiu $2, $6, -1
        0x0044_1035,    // seleqz $2, $2, $4
        0x0041_0825,    // or $1, $2, $1
        0x03e0_0009,    // jr $31
        0x0001_1000,    // sll $2, $1, 0
    ]
    .into_iter()
    .flat_map(u32::to_be_bytes)
    .collect();
    let code = decompile("r6-select", "MIPS:BE:64:R6", &[0xd8, 0x1f, 0, 0], &code);
    assert!(code.contains("return (long long)(int)"), "{code}");
}

/// `fmadd.d $f1, $f0, $f1, $f2; fcmp.slt.d $fcc0, $f0, $f1; movcf2fr $f0, $fcc0;
/// movfr2gr.s $r4, $f0`: the comparison reads the numbers in the registers, not their bits.
#[test]
fn a_loongarch_comparison_is_between_numbers() {
    let ret = 0x4c00_0020u32.to_le_bytes();
    let code: Vec<u8> = [0x0821_0401u32, 0x0c21_8400, 0x0114_d400, 0x0114_b404]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .chain(ret)
        .collect();
    let code = decompile("la64-fcmp", "Loongarch:LE:64:lp64d", &ret, &code);
    assert!(code.contains("a1 < a1 * a2 + a3"), "{code}");
}

/// Big-endian instruction words as an image's bytes.
fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

fn decompile_pa_risc(test: &str, code: &[u32]) -> String {
    // bv r0(rp); nop
    let ret = words(&[0xe840_c000, 0x0800_0240]);
    decompile(test, "pa-risc:BE:32:default", &ret, &words(code))
}

/// The branch of a PA-RISC compare is lifted with its delay slot. Its target is part of the
/// function when nothing else reaches it, and a block when it is otherwise only fallen into.
#[test]
fn a_pa_risc_conditional_branch_reaches_its_target() {
    // int past(int a, int b) { return a < 0 ? -1 : a + b; }
    let past = [
        0x8f40_6018, // cmpib,> 0,r26,1f
        0x0819_025c, // copy r25,ret0
        0x0b9a_061c, // add r26,ret0,ret0
        0xe840_c000, // bv r0(rp)
        0x0800_0240, // nop
        0xe840_c000, // 1: bv r0(rp)
        0x341c_3fff, // ldi -1,ret0
    ];
    let code = decompile_pa_risc("hppa-past", &past);
    for part in ["a1 < 0", "return a1 + a2;", "return -1;"] {
        assert!(code.contains(part), "{part}: {code}");
    }
    // int into(int a, int b) { return (a >= 0 ? a : b) + 1; }
    let into = [
        0x8740_6008, // cmpib,<= 0,r26,1f
        0x081a_025c, // copy r26,ret0
        0x0819_025c, // copy r25,ret0
        0xe840_c000, // 1: bv r0(rp)
        0x379c_0002, // ldo 1(ret0),ret0
    ];
    let code = decompile_pa_risc("hppa-into", &into);
    assert!(code.contains("return (a1 < 0 ? a2 : a1) + 1;"), "{code}");
}

/// `b,n` and `bv,n` leave at once: the first arm does not run into the second, nor the function
/// into the one after it, which stores.
#[test]
fn a_pa_risc_nullifying_branch_does_not_fall_through() {
    // int arms(int c, int a, int b) { return c ? a + 1 : b - 1; }
    let arms = [
        0x9340_3000, // cmpiclr,<> 0,r26,r0
        0xe800_000a, // b,n 1f
        0x373c_0002, // ldo 1(r25),ret0
        0xe840_c002, // bv,n r0(rp)
        0x371c_3fff, // 1: ldo -1(r24),ret0
        0xe840_c002, // bv,n r0(rp)
        0x0f3a_1280, // stw r26,0(r25)
        0xe840_c002, // bv,n r0(rp)
    ];
    let code = decompile_pa_risc("hppa-arms", &arms);
    let both = "if (a1 == 0) { return a3 - 1; } else { return a2 + 1; } }";
    assert!(code.contains(both), "{code}");
    // int slot(int a) { return a ? 2 : 1; }: a nullified branch is not taken
    let slot = [
        0x9340_3000, // cmpiclr,<> 0,r26,r0
        0xe800_0008, // b 1f
        0x341c_0002, // ldi 1,ret0
        0x341c_0004, // ldi 2,ret0
        0xe840_c002, // 1: bv,n r0(rp)
    ];
    let code = decompile_pa_risc("hppa-slot", &slot);
    assert!(
        code.contains("if (a1 != 0) { return 2; } else { return 1; }")
            || code.contains("if (a1 == 0) { return 1; } else { return 2; }"),
        "{code}"
    );
}

/// A nullified write that is the last instruction of its block keeps its condition.
#[test]
fn a_pa_risc_nullified_write_before_a_join_keeps_its_condition() {
    // int f(int a, int b) { if (a != 32 && a < 96) b += 2; return b; }, a biased by -64
    let code = [
        0x3415_0040, // ldi 32,r21
        0x8355_2012, // cmpb,=,n r21,r26,1f
        0x375a_3f81, // ldo -64(r26),r26
        0x9340_6000, // cmpiclr,<= 0,r26,r0
        0x3739_0004, // ldo 2(r25),r25
        0x0819_025c, // 1: copy r25,ret0
        0xe840_c002, // bv,n r0(rp)
    ];
    let code = decompile_pa_risc("hppa-nullified", &code);
    assert!(
        code.contains("a1 < 0") || code.contains("a1 < 64"),
        "{code}"
    );
}
