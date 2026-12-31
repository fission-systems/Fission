//! `float f(...)` returns in the low half of a register the caller's variable
//! is bound to as a whole. Reading that half back is no conversion.

use std::process::Command;

/// `fadd(a, b) * fmul(a, b)` in x86-64, the first result kept in `xmm2`.
#[test]
fn a_float_a_call_returns_is_not_converted_to_an_integer() {
    let caller: [&[u8]; 7] = [
        &[0x0f, 0x28, 0xd8],             // movaps xmm3, xmm0
        &[0xe8, 0x18, 0x00, 0x00, 0x00], // call 0x1020
        &[0x0f, 0x28, 0xd0],             // movaps xmm2, xmm0
        &[0x0f, 0x28, 0xc3],             // movaps xmm0, xmm3
        &[0xe8, 0x1d, 0x00, 0x00, 0x00], // call 0x1030
        &[0xf3, 0x0f, 0x59, 0xc2],       // mulss xmm0, xmm2
        &[0xc3],                         // ret
    ];
    let mut image = caller.concat();
    image.resize(0x20, 0xcc);
    image.extend([0xf3, 0x0f, 0x58, 0xc1, 0xc3]); // addss xmm0, xmm1; ret
    image.resize(0x30, 0xcc);
    image.extend([0xf3, 0x0f, 0x59, 0xc1, 0xc3]); // mulss xmm0, xmm1; ret

    let dir = std::env::temp_dir().join(format!("fission-float-result-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let blob = dir.join("blob.bin");
    std::fs::write(&blob, image).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", "x86:LE:64:default", "--base", "0x1000"])
        .args(["decomp", blob.to_str().unwrap(), "--addr", "0x1000"])
        .arg("--no-db")
        .output()
        .expect("run fission_cli");
    std::fs::remove_dir_all(&dir).ok();
    let code = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{code}");
    let product = code
        .lines()
        .find(|line| line.trim_start().starts_with("return "))
        .unwrap_or_else(|| panic!("no product returned:\n{code}"));
    assert!(product.contains(" * "), "{code}");
    assert!(!product.contains("(uint)"), "{code}");
}
