//! A RISC-V `vsetvli` decompiles as a value, not a call: a return value set
//! before it is still the function's return value.

use serde_json::Value;
use std::process::Command;

/// A minimal static RV64 ELF: one RX segment at 0x10000, `code` at 0x10078
/// with the entry at its first instruction.
fn elf_riscv64(code: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 0x78];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // little-endian
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&0x10078u64.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[48..52].copy_from_slice(&5u32.to_le_bytes()); // RVC, double-float ABI
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());
    let size = (0x78 + code.len()) as u64;
    let ph = &mut out[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // R X
    ph[16..24].copy_from_slice(&0x10000u64.to_le_bytes());
    ph[24..32].copy_from_slice(&0x10000u64.to_le_bytes());
    ph[32..40].copy_from_slice(&size.to_le_bytes());
    ph[40..48].copy_from_slice(&size.to_le_bytes());
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
    out.extend_from_slice(code);
    out
}

#[test]
fn riscv_vsetvli_is_a_value_not_a_call() {
    let insns: [u32; 4] = [
        0x0000_8067, // ret: the entry point, whose parameters are unknown
        0x0005_8513, // mv a0, a1
        0x0d06_7057, // vsetvli zero, a2, e32, m1, ta, ma
        0x0000_8067, // ret
    ];
    let code: Vec<u8> = insns.iter().flat_map(|insn| insn.to_le_bytes()).collect();
    let dir = std::env::temp_dir().join(format!("fission-rvvset-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let elf = dir.join("vset.elf");
    std::fs::write(&elf, elf_riscv64(&code)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["decomp", elf.to_str().unwrap(), "--addr", "0x1007c"])
        .args(["--json", "--no-db"])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "decomp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).expect("decomp json");
    let entry = body
        .as_array()
        .and_then(|rows| rows.first())
        .unwrap_or(&body);
    let code = entry["code"].as_str().expect("code");
    assert!(code.contains("vsetvl(a2, 208)"), "{code}");
    assert!(code.contains("return a1;"), "{code}");
}
