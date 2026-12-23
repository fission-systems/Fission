//! A C float-to-integer cast on RISC-V (`fcvt.{w,wu,l,lu}.{s,d}` with `rtz`)
//! decompiles as a cast: the saturation the architecture specifies for an
//! out-of-range value is the emulator's conversion rule, not code in the output.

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
    // `fcvt.<kind> a0, fa0, rtz` and the cast it is.
    let cases: [(&str, [u8; 4], &str); 4] = [
        ("w_d", [0x53, 0x15, 0x05, 0xc2], "(int)"),
        ("l_d", [0x53, 0x15, 0x25, 0xc2], "(long long)"),
        ("wu_s", [0x53, 0x15, 0x15, 0xc0], "(uint)"),
        ("lu_d", [0x53, 0x15, 0x35, 0xc2], "(unsigned long long)"),
    ];
    for (name, fcvt, cast) in cases {
        let mut bytes = fcvt.to_vec();
        bytes.extend([0x67, 0x80, 0x00, 0x00]); // ret
        let code = decompile(name, &bytes);
        let body = &code[code.find('{').expect("function body")..];
        assert!(body.contains(cast), "{name}: no {cast} cast:\n{code}");
        // One statement, the return: no range tests, no user operation.
        assert_eq!(
            body.matches(';').count(),
            1,
            "{name}: the cast is not the whole body:\n{code}"
        );
        assert!(
            !body.contains("float_to_unsigned"),
            "{name}: a call stands for the cast:\n{code}"
        );
    }
}
