//! .NET ReadyToRun images built for Linux, macOS or the BSDs store their
//! native machine XOR a per-OS constant. They carry ordinary x86-64/ARM64
//! code and load as that machine; nothing else gets the XOR undone.

use fission_loader::LoadedBinary;
use std::path::PathBuf;

fn fixture() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_seh_guarded_test.exe");
    std::fs::read(path).expect("fixture")
}

fn pe_offset(d: &[u8]) -> usize {
    u32::from_le_bytes(d[0x3c..0x40].try_into().unwrap()) as usize
}

fn set_machine(d: &mut [u8], machine: u16) {
    let at = pe_offset(d) + 4;
    d[at..at + 2].copy_from_slice(&machine.to_le_bytes());
}

/// Point data directory 14 (the CLR runtime header) at something non-empty.
fn set_clr_directory(d: &mut [u8]) {
    let optional = pe_offset(d) + 24;
    assert_eq!(u16::from_le_bytes([d[optional], d[optional + 1]]), 0x20b);
    let entry = optional + 112 + 14 * 8;
    d[entry..entry + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    d[entry + 4..entry + 8].copy_from_slice(&0x48u32.to_le_bytes());
}

fn load(d: Vec<u8>) -> Result<LoadedBinary, String> {
    LoadedBinary::from_bytes(d, "r2r.dll".into()).map_err(|e| e.to_string())
}

#[test]
fn linux_and_apple_ready_to_run_images_load_as_their_native_machine() {
    for os_override in [0x7B79u16, 0x4644] {
        let mut d = fixture();
        set_machine(&mut d, 0x8664 ^ os_override);
        set_clr_directory(&mut d);
        let binary = load(d).unwrap_or_else(|e| panic!("{os_override:#x}: {e}"));
        let arch = binary.architecture.as_ref().expect("architecture");
        assert_eq!((arch.processor.as_str(), arch.bitness), ("x86", 64));
    }
}

#[test]
fn the_override_is_undone_only_for_an_image_with_a_clr_header() {
    let mut d = fixture();
    set_machine(&mut d, 0x8664 ^ 0x7B79);
    let error = load(d).expect_err("no CLR header, no ReadyToRun override");
    assert!(error.contains("unsupported machine for PE"), "{error}");

    // A machine no override maps to a known one is still refused.
    let mut d = fixture();
    set_machine(&mut d, 0x0200);
    set_clr_directory(&mut d);
    assert!(load(d).is_err());
}
