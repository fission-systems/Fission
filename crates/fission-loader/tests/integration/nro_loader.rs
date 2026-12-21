//! Nintendo Switch homebrew NRO0 executables (`fixtures/nro/README.md`). The
//! fixture is hand-built from the NRO layout; `llvm-mc --disassemble
//! --triple=aarch64-unknown-none-elf` decodes the branch at 0 and the code at
//! 0x80 as `b #128`, `mov w0, #42`, `ret`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const IMAGE_BASE: u64 = 0x0800_0000;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/nro")
            .join("hello.nro"),
    )
    .expect("read NRO fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.nro".to_string()).expect("load NRO")
}

#[test]
fn an_nro_maps_text_rodata_data_and_bss_from_its_header() {
    let binary = load(fixture());
    assert_eq!(binary.format, "NRO");
    assert_eq!(binary.arch_spec, "AARCH64:LE:64:v8A");
    assert_eq!(binary.sleigh_language_id(), Some("AARCH64:LE:64:v8A"));
    assert!(binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, IMAGE_BASE);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "nro-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "AARCH64");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 64);
    assert_eq!(architecture.variant, "v8A");
    assert_eq!(binary.image_base, IMAGE_BASE);
    assert_eq!(binary.entry_point, IMAGE_BASE);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, IMAGE_BASE);
    assert_eq!(text.virtual_size, 0x88);
    assert_eq!(text.file_offset, 0);
    assert_eq!(text.file_size, 0x88);
    assert!(text.is_executable && text.is_readable && !text.is_writable);

    let ro = binary
        .sections
        .iter()
        .find(|s| s.name == ".rodata")
        .expect(".rodata section");
    assert_eq!(ro.virtual_address, IMAGE_BASE + 0x88);
    assert_eq!(ro.file_offset, 0x88);
    assert_eq!(ro.file_size, 4);
    assert!(!ro.is_executable && ro.is_readable && !ro.is_writable);

    let data = binary
        .sections
        .iter()
        .find(|s| s.name == ".data")
        .expect(".data section");
    assert_eq!(data.virtual_address, IMAGE_BASE + 0x8c);
    assert_eq!(data.file_offset, 0x8c);
    assert_eq!(data.file_size, 4);
    assert!(!data.is_executable && data.is_readable && data.is_writable);

    let bss = binary
        .sections
        .iter()
        .find(|s| s.name == ".bss")
        .expect(".bss section");
    assert_eq!(bss.virtual_address, IMAGE_BASE + 0x90);
    assert_eq!(bss.virtual_size, 0x10);
    assert_eq!(bss.file_size, 0);
    assert!(!bss.is_executable && bss.is_readable && bss.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, IMAGE_BASE);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(
        binary.view_bytes(IMAGE_BASE, 4),
        Some(&[0x20, 0x00, 0x00, 0x14][..])
    );
    assert_eq!(
        binary.view_bytes(IMAGE_BASE + 0x80, 8),
        Some(&[0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6][..])
    );
    assert_eq!(binary.va_to_file_offset(IMAGE_BASE + 0x80), Some(0x80));
}

#[test]
fn nro_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.nro".to_string());
    }

    // Declared image larger than the file.
    let mut bad = bytes.clone();
    bad[0x18..0x1c].copy_from_slice(&0x91u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nro".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Declared image smaller than the header.
    let mut bad = bytes.clone();
    bad[0x18..0x1c].copy_from_slice(&0x7fu32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nro".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Unsupported header version.
    let mut bad = bytes.clone();
    bad[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nro".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // A non-zero text offset is refused instead of guessing the ABI entry.
    let mut bad = bytes.clone();
    bad[0x20..0x24].copy_from_slice(&0x80u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nro".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("UnsupportedFormat"), "{err}");

    // Text size zero or extending past the declared image.
    for value in [0u32, 0x91] {
        let mut bad = bytes.clone();
        bad[0x24..0x28].copy_from_slice(&value.to_le_bytes());
        assert!(LoadedBinary::from_bytes(bad, "bad.nro".to_string()).is_err());
    }

    // Overlapping rodata and text, and a segment past the declared image.
    let mut bad = bytes.clone();
    bad[0x28..0x2c].copy_from_slice(&0x80u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nro".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("overlaps"), "{err}");

    let mut bad = bytes.clone();
    bad[0x30..0x34].copy_from_slice(&0x90u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nro".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");
}
