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
    "/../fission-sleigh/fixtures/loongarch64_bitops.elf"
);

const SPARC64_STACK_ARGS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/fixtures/sparc64_stack_args.elf"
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

/// Run `fission_cli call` on raw bytecode loaded at 0x1000.
fn call_raw(language: &str, code: &[u8], args: &[&str]) -> std::process::Output {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "fission-call-raw-{}-{}.bin",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, code).expect("write code");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fission_cli"));
    command
        .args(["--language", language, "--base", "0x1000", "call"])
        .arg(&path)
        .args(["--addr", "0x1000", "--json"])
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    for arg in args {
        command.args(["--arg", arg]);
    }
    let output = command.output().expect("run fission_cli");
    let _ = std::fs::remove_file(&path);
    output
}

/// Lua 5.4 `ADD r2,r0,r1; RETURN1`: nothing answers the VM's arithmetic
/// userop, so there is no result to report. It was reported as `returned` with
/// a value computed from the zero the harness puts in its place.
#[test]
fn call_refuses_a_result_computed_after_an_unanswered_userop() {
    let code = [
        0x22, 0x01, 0x00, 0x01, 0x2e, 0x00, 0x01, 0x00, 0x48, 0x01, 0x00, 0x00,
    ];
    let output = call_raw("Lua:LE:32:5.4", &code, &["1", "2"]);
    assert!(!output.status.success(), "{output:?}");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(report.contains("does not answer"), "{report}");
    assert!(!report.contains("return_value"), "{report}");
}

/// JVM parameters are locals, which `--arg` does not reach: `iload_0; iload_1;
/// iadd; ireturn` returned 0 for `--arg 3 --arg 4`. Without arguments the
/// method still runs.
#[test]
fn call_refuses_arguments_a_virtual_machine_would_not_see() {
    let language = "JVM:BE:32:default";
    let output = call_raw(language, &[0x1a, 0x1b, 0x60, 0xac], &["3", "4"]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not modeled"), "{stderr}");
    // iconst_2; iconst_3; iadd; ireturn
    let output = call_raw(language, &[0x05, 0x06, 0x60, 0xac], &[]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"return_value\": \"0x5\""), "{stdout}");
}

/// x86-64 code whose system call nothing answers. What it returns afterwards
/// is reported, with the call named, only when no answer could change it.
#[test]
fn call_reports_a_result_an_unanswered_operation_does_not_decide() {
    let language = "x86:LE:64:default";
    // syscall; mov eax, 7; ret
    let output = call_raw(
        language,
        &[0x0f, 0x05, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3],
        &[],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(report["return_value"], "0x7");
    assert_eq!(report["unanswered"].as_array().map(Vec::len), Some(1));

    // syscall; ret, and mov rdi, rsp; syscall; mov eax, 7; ret: the first
    // returns the answer, the second hands the kernel memory to write.
    let handed = [
        0x48, 0x89, 0xe7, 0x0f, 0x05, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3,
    ];
    for (code, reason) in [
        (&[0x0f, 0x05, 0xc3][..], "depends on their values"),
        (&handed[..], "is unknown"),
    ] {
        let output = call_raw(language, code, &[]);
        assert!(!output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let words: Vec<&str> = stderr
            .split_whitespace()
            .filter(|&w| w != "\u{2502}")
            .collect();
        assert!(words.join(" ").contains(reason), "{stderr}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }
}

/// Barriers, prefetches and cache-line writebacks leave nothing unanswered:
/// `call` reported the result of code that has one before it refused what
/// follows an unanswered operation.
#[test]
fn call_runs_past_ordering_and_hint_instructions() {
    let words = |words: &[u32], big_endian: bool| -> Vec<u8> {
        let bytes = |word: &u32| match big_endian {
            true => word.to_be_bytes(),
            false => word.to_le_bytes(),
        };
        words.iter().flat_map(bytes).collect()
    };
    for (language, code) in [
        // clflush [rsp]; mov eax, 7; ret
        (
            "x86:LE:64:default",
            vec![0x0f, 0xae, 0x3c, 0x24, 0xb8, 7, 0, 0, 0, 0xc3],
        ),
        // prfm pldl1keep, [sp]; yield; mov w0, #7; ret
        (
            "AARCH64:LE:64:v8A",
            words(&[0xf980_03e0, 0xd503_203f, 0x5280_00e0, 0xd65f_03c0], false),
        ),
        // sync; pref 0, 0(sp); jr ra; li v0, 7
        (
            "MIPS:BE:32:default",
            words(&[0x0000_000f, 0xcfa0_0000, 0x03e0_0008, 0x2402_0007], true),
        ),
        // sync; isync; dcbt 0, r1; dcbst 0, r1; icbi 0, r1; li r3, 7; blr
        (
            "PowerPC:BE:32:default",
            words(
                &[
                    0x7c00_04ac,
                    0x4c00_012c,
                    0x7c00_0a2c,
                    0x7c00_086c,
                    0x7c00_0fac,
                    0x3860_0007,
                    0x4e80_0020,
                ],
                true,
            ),
        ),
        // fence; fence.i; li a0, 7; ret
        (
            "RISCV:LE:64:default",
            words(&[0x0ff0_000f, 0x0000_100f, 0x0070_0513, 0x0000_8067], false),
        ),
    ] {
        let output = call_raw(language, &code, &[]);
        assert!(output.status.success(), "{language}: {output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(report["return_value"], "0x7", "{language}: {report}");
        assert_eq!(report.get("unanswered"), None, "{language}: {report}");
    }
}
