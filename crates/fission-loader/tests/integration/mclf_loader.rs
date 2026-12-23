//! MobiCore MCLF trustlet images (`fixtures/mclf/README.md`). The fixture is
//! hand-built from the MCLF header layout; `llvm-mc --disassemble
//! --triple=thumbv7-none-eabi` over its four Thumb bytes prints
//! `movs r0, #42; bx lr`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const TEXT_VA: u64 = 0x0010_0000;
const ENTRY: u64 = 0x0010_0100;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/mclf")
            .join("hello.mclf"),
    )
    .expect("read MCLF fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.mclf".to_string()).expect("load MCLF")
}

#[test]
fn an_mclf_maps_text_data_bss_and_thumb_entry() {
    let binary = load(fixture());
    assert_eq!(binary.format, "MCLF");
    assert_eq!(binary.arch_spec, "ARM:LE:32:v7");
    assert_eq!(binary.sleigh_language_id(), Some("ARM:LE:32:v7"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, TEXT_VA);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "mclf-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "ARM");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "v7");
    assert_eq!(binary.image_base, TEXT_VA);
    assert_eq!(binary.entry_point, ENTRY);
    assert!(binary.holds_low_bit_mode_code());
    assert!(binary.runs_in_low_bit_mode(ENTRY));
    assert!(binary.decodes_in_low_bit_mode(ENTRY));

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, TEXT_VA);
    assert_eq!(text.virtual_size, 0x110);
    assert_eq!(text.file_offset, 0);
    assert_eq!(text.file_size, 0x110);
    assert!(text.is_executable && text.is_readable && !text.is_writable);

    let data = binary
        .sections
        .iter()
        .find(|s| s.name == ".data")
        .expect(".data section");
    assert_eq!(data.virtual_address, 0x0020_0000);
    assert_eq!(data.file_offset, 0x110);
    assert_eq!(data.file_size, 8);
    assert!(!data.is_executable && data.is_readable && data.is_writable);

    let bss = binary
        .sections
        .iter()
        .find(|s| s.name == ".bss")
        .expect(".bss section");
    assert_eq!(bss.virtual_address, 0x0020_0008);
    assert_eq!(bss.virtual_size, 0x20);
    assert_eq!(bss.file_size, 0);
    assert!(!bss.is_executable && bss.is_readable && bss.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, ENTRY);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(
        binary.view_bytes(ENTRY, 4),
        Some(&[0x2a, 0x20, 0x70, 0x47][..])
    );
    assert_eq!(binary.view_bytes(0x0020_0000, 8), Some(&b"DATA1234"[..]));
    assert_eq!(binary.va_to_file_offset(ENTRY), Some(0x100));
}

#[test]
fn mclf_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.mclf".to_string());
    }

    // Version below the minimum.
    let mut bad = bytes.clone();
    bad[0x04..0x08].copy_from_slice(&0x0002_0000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Zero text length, zero text address, zero entry.
    for (at, value) in [(0x34usize, 0u32), (0x30, 0), (0x44, 0)] {
        let mut bad = bytes.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("MalformedHeader"), "{err}");
    }

    // Text/data span past the file.
    let mut bad = bytes.clone();
    bad[0x3c..0x40].copy_from_slice(&0x1000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Text, data and BSS ranges wrapping the 32-bit address space.
    let mut bad = bytes.clone();
    bad[0x30..0x34].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    let mut bad = bytes.clone();
    bad[0x38..0x3c].copy_from_slice(&0xffff_fffcu32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    let mut bad = bytes.clone();
    bad[0x38..0x3c].copy_from_slice(&0xffff_fff8u32.to_le_bytes());
    bad[0x40..0x44].copy_from_slice(&0x20u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Entry (after masking the Thumb bit) outside text.
    let mut bad = bytes;
    bad[0x44..0x48].copy_from_slice(&0x0030_0001u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.mclf".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");
}
