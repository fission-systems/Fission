//! Decompiler output of ordinary code for 8-bit microcontrollers, from raw
//! images: what an instruction does besides its result (the return address a
//! call pushes and a return pops, the decimal mode of an addition) must not
//! show up as source.

use serde_json::Value;
use std::process::Command;

fn decompile(name: &str, language: &str, base: &str, bytes: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-mcu8-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let blob = dir.join("blob.bin");
    std::fs::write(&blob, bytes).expect("write the image");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", language, "--base", base, "decomp"])
        .arg(&blob)
        .args(["--addr", base, "--json", "--no-db"])
        .output()
        .expect("run fission_cli");
    std::fs::remove_dir_all(&dir).expect("remove the image");
    assert!(
        output.status.success(),
        "{language}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: Value = serde_json::from_slice(&output.stdout).expect("decomp json");
    let entry = body
        .as_array()
        .and_then(|rows| rows.first())
        .unwrap_or(&body);
    entry["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{language}: no code in {body:?}"))
        .to_string()
}

/// `ldw x, (3, sp); addw x, (5, sp); popw y; addw sp, #4; jp (y)`: SDCC's
/// callee-cleaned return of `int f(int, int)`.
#[test]
fn stm8_jump_to_the_popped_return_address_returns_the_sum() {
    let code = decompile(
        "stm8",
        "STM8:BE:16:default",
        "0x8000",
        &[
            0x1e, 0x03, 0x72, 0xfb, 0x05, 0x90, 0x85, 0x5b, 0x04, 0x90, 0xfc,
        ],
    );
    assert!(!code.contains("(*)"), "a call through the address:\n{code}");
    assert!(
        code.lines()
            .any(|line| line.trim_start().starts_with("return ") && line.contains(" + ")),
        "the sum is the result:\n{code}"
    );
}

/// `incw x; ret`: SDCC's `int f(int a) { return a + 1; }`. `X` holds a word
/// result; the byte result register `A` is not written.
#[test]
fn stm8_word_result_is_returned() {
    let code = decompile("stm8_word", "STM8:BE:16:default", "0x8000", &[0x5c, 0x81]);
    assert!(
        code.lines()
            .any(|line| line.trim_start().starts_with("return ") && line.contains(" + 1")),
        "the sum is the result:\n{code}"
    );
}

/// `clc; adc $80; jsr $2000; clc; adc $81; rts`. `D` is clear wherever a
/// compiler's code adds, so the binary sum is all there is.
#[test]
fn mos6502_addition_prints_no_decimal_path() {
    for language in [
        "6502:LE:16:default",
        "65C02:LE:16:default",
        "HuC6280:LE:16:default",
    ] {
        let code = decompile(
            &language.replace(':', "_"),
            language,
            "0x1000",
            &[0x18, 0x65, 0x80, 0x20, 0x00, 0x20, 0x18, 0x65, 0x81, 0x60],
        );
        assert!(code.contains(" + "), "{language}:\n{code}");
        for decimal in ["% 16", "160", "96"] {
            assert!(!code.contains(decimal), "{language} `{decimal}`:\n{code}");
        }
    }
}

/// `sed; clc; adc $80; cld; rts`: the function asks for decimal digits.
#[test]
fn mos6502_addition_after_sed_stays_decimal() {
    let code = decompile(
        "6502_sed",
        "6502:LE:16:default",
        "0x1000",
        &[0xf8, 0x18, 0x65, 0x80, 0xd8, 0x60],
    );
    assert!(code.contains("% 16"), "{code}");
}

/// `ldi r24, 5; ldi r25, 0; rcall f; ldi r24, 7; ldi r25, 0; rcall f; ret;
/// f: sts 0x100, r24; ret`, for a 2-byte and a 3-byte program counter.
#[test]
fn avr_return_addresses_do_not_reach_the_output() {
    for language in [
        "avr8:LE:16:default",
        "avr8:LE:16:extended",
        "avr8:LE:16:atmega256",
    ] {
        let code = decompile(
            &language.replace(':', "_"),
            language,
            "0x1000",
            &[
                0x85, 0xe0, 0x90, 0xe0, 0x04, 0xd0, 0x87, 0xe0, 0x90, 0xe0, 0x01, 0xd0, 0x08, 0x95,
                0x80, 0x93, 0x00, 0x01, 0x08, 0x95,
            ],
        );
        assert_eq!(
            code.matches("sub_100e(").count(),
            2 + 1,
            "{language}:\n{code}"
        );
        for pushed in ["<<", ">>", "4102", "4108"] {
            assert!(!code.contains(pushed), "{language} `{pushed}`:\n{code}");
        }
        assert!(
            code.lines().any(|line| line.starts_with("void ")),
            "{language} returns nothing:\n{code}"
        );
    }
}
