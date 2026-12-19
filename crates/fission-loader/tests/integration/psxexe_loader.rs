//! Sony PlayStation PS-X EXE files (`fixtures/psxexe/README.md`). The fixture
//! is hand-built from the PS-X EXE header layout; `objdump -D -b binary -m
//! mips:isa32 -EL` over its 12 text bytes prints `li v0,42; jr ra; nop`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const LOAD_ADDRESS: u64 = 0x8001_0000;
const TEXT: [u8; 12] = [
    0x2a, 0x00, 0x02, 0x24, 0x08, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00,
];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/psxexe")
            .join("hello.psx"),
    )
    .expect("read PSX EXE fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.psx".to_string()).expect("load PSX EXE")
}

#[test]
fn a_psx_exe_maps_text_at_t_addr_and_seeds_pc0() {
    let binary = load(fixture());
    assert_eq!(binary.format, "PSX EXE");
    assert_eq!(binary.arch_spec, "MIPS:LE:32:default");
    assert_eq!(binary.sleigh_language_id(), Some("MIPS:LE:32:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, LOAD_ADDRESS);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "psxexe-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "MIPS");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, LOAD_ADDRESS);
    assert_eq!(binary.entry_point, LOAD_ADDRESS);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(section.virtual_address, LOAD_ADDRESS);
    assert_eq!(section.virtual_size, TEXT.len() as u64);
    assert_eq!(section.file_offset, 0x800);
    assert_eq!(section.file_size, TEXT.len() as u64);
    assert!(section.is_executable && section.is_readable && !section.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, LOAD_ADDRESS);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(binary.view_bytes(LOAD_ADDRESS, TEXT.len()), Some(&TEXT[..]));
    assert_eq!(binary.va_to_file_offset(LOAD_ADDRESS), Some(0x800));
}

#[test]
fn psx_exe_entry_is_inside_text_not_forced_to_its_start() {
    let mut bytes = fixture();
    bytes[0x10..0x14].copy_from_slice(&((LOAD_ADDRESS + 4) as u32).to_le_bytes());
    let binary = load(bytes);
    assert_eq!(binary.entry_point, LOAD_ADDRESS + 4);
    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, LOAD_ADDRESS + 4);
}

#[test]
fn psx_exe_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.psx".to_string());
    }

    // Text size larger than the bytes after the 0x800-byte header.
    let mut bad = bytes.clone();
    bad[0x1c..0x20].copy_from_slice(&(TEXT.len() as u32 + 1).to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.psx".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Zero-length text.
    let mut bad = bytes.clone();
    bad[0x1c..0x20].copy_from_slice(&0u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.psx".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Load address plus text size wraps past the 32-bit address space.
    let mut bad = bytes.clone();
    bad[0x18..0x1c].copy_from_slice(&0xffff_fffcu32.to_le_bytes());
    bad[0x1c..0x20].copy_from_slice(&8u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.psx".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Entry PC0 before and at the end of the text.
    for pc0 in [LOAD_ADDRESS - 4, LOAD_ADDRESS + TEXT.len() as u64] {
        let mut bad = bytes.clone();
        bad[0x10..0x14].copy_from_slice(&(pc0 as u32).to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.psx".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("SectionOutOfBounds"), "{err}");
    }
}
