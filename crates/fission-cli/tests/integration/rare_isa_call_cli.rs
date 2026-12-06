//! Rare-ISA semantics run in Fission's emulator (`fission_cli call`) against
//! values derived from the architecture definition, not from the spec under
//! test: Rust's own `rotate_right`/shift operators and the ABI's documented
//! stack layout give the expected results.
//!
//! LoongArch: LoongArch Reference Manual Vol. 1 v1.10, 2.2.2.1-2.2.2.4 (shifts
//! and rotates) and 2.2.3.8 (`bstrins`). `.w` results are sign-extended to 64
//! bits. SPARC V9: the 7th integer argument is at `%sp + 0x7ff + 0xb0`
//! (stack bias plus the register-window save area and six home slots).

use std::process::Command;

const LOONGARCH64_BITOPS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/testdata/loongarch64_bitops.elf"
);

const SPARC64_STACK_ARGS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/testdata/sparc64_stack_args.elf"
);

/// `fission_cli call <fixture> --name <name> --arg ...`, parsed to the
/// returned register value.
fn call(fixture: &str, name: &str, args: &[u64]) -> u64 {
    let mut argv = vec![
        "call".to_string(),
        fixture.to_string(),
        "--name".to_string(),
        name.to_string(),
    ];
    for arg in args {
        argv.push("--arg".to_string());
        argv.push(format!("0x{arg:x}"));
    }
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(&argv)
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let value = stdout
        .rsplit("returned 0x")
        .next()
        .filter(|_| stdout.contains("returned 0x"))
        .unwrap_or_else(|| panic!("{name}: no return value in:\n{stdout}"))
        .trim();
    u64::from_str_radix(value, 16).unwrap_or_else(|e| panic!("{name}: {value}: {e}"))
}

fn sext32(value: u32) -> u64 {
    value as i32 as i64 as u64
}

#[test]
fn loongarch64_rotates_shifts_and_bit_inserts_match_the_manual() {
    let f = LOONGARCH64_BITOPS;
    for (x, n) in [(0x8000_0001u32, 1u32), (0x1234_5678, 8), (0xdead_beef, 31)] {
        assert_eq!(
            call(f, "rotr_w", &[x.into(), n.into()]),
            sext32(x.rotate_right(n)),
            "rotr.w 0x{x:x} by {n}"
        );
    }
    for x in [0x8000_0001u32, 0x1234_5678] {
        assert_eq!(
            call(f, "rotri_w", &[x.into()]),
            sext32(x.rotate_right(25)),
            "rotri.w 0x{x:x} by 25"
        );
    }
    for (x, n) in [
        (0x8000_0000_0000_0001u64, 1u64),
        (0x0123_4567_89ab_cdef, 12),
        (0x0123_4567_89ab_cdef, 63),
    ] {
        assert_eq!(
            call(f, "rotr_d", &[x, n]),
            x.rotate_right(n as u32),
            "rotr.d 0x{x:x} by {n}"
        );
    }
    let x = 0x0123_4567_89ab_cdefu64;
    assert_eq!(call(f, "rotri_d", &[x]), x.rotate_right(37), "rotri.d");
    // Shift amounts above 31 are where a 5-bit mask goes wrong.
    assert_eq!(call(f, "slli_d", &[0xffff]), 0xffffu64 << 37, "slli.d");
    let negative = 0x8000_0000_0000_0000u64;
    assert_eq!(
        call(f, "srai_d", &[negative]),
        ((negative as i64) >> 37) as u64,
        "srai.d"
    );
    assert_eq!(call(f, "srli_d", &[negative]), negative >> 37, "srli.d");
    // bstrins.w rd, rj, 11, 4: bits 11..4 of rd take bits 7..0 of rj; the
    // 32-bit result is sign-extended.
    for (d, s) in [(0x1111_1111u32, 0xabu32), (0x8000_0000, 0x1ff)] {
        assert_eq!(
            call(f, "bstrins_w", &[d.into(), s.into()]),
            sext32((d & !0xff0) | ((s & 0xff) << 4)),
            "bstrins.w d=0x{d:x} s=0x{s:x}"
        );
    }
    // bstrins.d rd, rj, 39, 32.
    let (d, s) = (0x1111_1111_1111_1111u64, 0xabu64);
    assert_eq!(
        call(f, "bstrins_d", &[d, s]),
        (d & !0xff_0000_0000) | ((s & 0xff) << 32),
        "bstrins.d"
    );
}

/// `eight_args` reads its 7th and 8th arguments with `ldx [%sp+0x8af]` and
/// `ldx [%sp+0x8b7]`. A SPARC32-style `0x5c + 8n` slot fed it zeros.
#[test]
fn sparc64_stack_arguments_sit_past_the_bias_and_window_save_area() {
    let expected = (1i64 - 2 + 3 - 4 + 5 - 6 + 7 * 100 + 8 * 1000) as u64;
    assert_eq!(
        call(SPARC64_STACK_ARGS, "eight_args", &[1, 2, 3, 4, 5, 6, 7, 8]),
        expected
    );
    // The machine code's own caller lays the arguments out; it must agree.
    assert_eq!(call(SPARC64_STACK_ARGS, "_start", &[]), expected);
}
