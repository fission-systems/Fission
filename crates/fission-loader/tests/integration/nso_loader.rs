//! Nintendo Switch NSO0 executables (`fixtures/nso/README.md`). The fixture is
//! hand-built from the NSO0 header layout; `llvm-mc --disassemble
//! --triple=aarch64-unknown-none-elf` over the decompressed text prints
//! `mov w0, #42; ret`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const IMAGE_BASE: u64 = 0x0800_0000;
const TEXT: [u8; 8] = [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/nso")
            .join("hello.nso"),
    )
    .expect("read NSO fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.nso".to_string()).expect("load NSO")
}

#[test]
fn an_nso_decompresses_checks_hashes_and_maps_its_segments() {
    let binary = load(fixture());
    assert_eq!(binary.format, "NSO");
    assert_eq!(binary.arch_spec, "AARCH64:LE:64:v8A");
    assert_eq!(binary.sleigh_language_id(), Some("AARCH64:LE:64:v8A"));
    assert!(binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, IMAGE_BASE);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "nso-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "AARCH64");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 64);
    assert_eq!(architecture.variant, "v8A");
    assert_eq!(binary.image_base, IMAGE_BASE);
    assert_eq!(binary.entry_point, IMAGE_BASE);
    assert_eq!(binary.data.as_slice().len(), 0x10);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, IMAGE_BASE);
    assert_eq!(text.virtual_size, 8);
    assert_eq!(text.file_offset, 0);
    assert_eq!(text.file_size, 8);
    assert!(text.is_executable && text.is_readable && !text.is_writable);

    let ro = binary
        .sections
        .iter()
        .find(|s| s.name == ".rodata")
        .expect(".rodata section");
    assert_eq!(ro.virtual_address, IMAGE_BASE + 0x1000);
    assert_eq!(ro.file_offset, 8);
    assert_eq!(ro.file_size, 4);
    assert!(!ro.is_executable && ro.is_readable && !ro.is_writable);

    let data = binary
        .sections
        .iter()
        .find(|s| s.name == ".data")
        .expect(".data section");
    assert_eq!(data.virtual_address, IMAGE_BASE + 0x2000);
    assert_eq!(data.file_offset, 12);
    assert_eq!(data.file_size, 4);
    assert!(!data.is_executable && data.is_readable && data.is_writable);

    let bss = binary
        .sections
        .iter()
        .find(|s| s.name == ".bss")
        .expect(".bss section");
    assert_eq!(bss.virtual_address, IMAGE_BASE + 0x2004);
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
    assert_eq!(binary.view_bytes(IMAGE_BASE, 8), Some(&TEXT[..]));
    assert_eq!(
        binary.view_bytes(IMAGE_BASE + 0x1000, 4),
        Some(&b"RO!!"[..])
    );
    assert_eq!(
        binary.view_bytes(IMAGE_BASE + 0x2000, 4),
        Some(&b"DATA"[..])
    );
    assert_eq!(binary.va_to_file_offset(IMAGE_BASE + 0x1000), Some(8));
}

#[test]
fn nso_refuses_truncated_or_invalid_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.nso".to_string());
    }

    // zbic/zstd compression is refused by name.
    let mut bad = bytes.clone();
    bad[0x0c..0x10].copy_from_slice(&(0x39u32 | (1 << 7)).to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("UnsupportedFormat"), "{err}");

    // Non-zero text memory offset is refused.
    let mut bad = bytes.clone();
    bad[0x14..0x18].copy_from_slice(&0x1000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("UnsupportedFormat"), "{err}");

    // Corrupt compressed text byte: the SHA-256 check fails.
    let mut bad = bytes.clone();
    bad[0x105] ^= 0xff;
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SHA-256 mismatch"), "{err}");

    // Corrupt a stored hash byte.
    let mut bad = bytes.clone();
    bad[0xa0] ^= 0xff;
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SHA-256 mismatch"), "{err}");

    // Compressed size zero, text size zero, file offset out of bounds.
    let mut bad = bytes.clone();
    bad[0x60..0x64].copy_from_slice(&0u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    let mut bad = bytes.clone();
    bad[0x18..0x1c].copy_from_slice(&0u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    let mut bad = bytes.clone();
    bad[0x10..0x14].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Overlapping file and memory segment ranges.
    let mut bad = bytes.clone();
    bad[0x20..0x24].copy_from_slice(&0x104u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("overlaps"), "{err}");

    let mut bad = bytes;
    bad[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nso".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("overlaps"), "{err}");
}
