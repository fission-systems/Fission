//! Game Boy Advance ROMs (`fixtures/gba/README.md`). The fixture is hand-built
//! from the GBA cartridge header layout; `llvm-mc --disassemble
//! --triple=armv4t-none-eabi` decodes the entry branch and function as
//! `b #184`, `mov r0, #42`, `bx lr`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const IMAGE_BASE: u64 = 0x0800_0000;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/gba")
            .join("hello.gba"),
    )
    .expect("read GBA fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.gba".to_string()).expect("load GBA")
}

#[test]
fn a_gba_rom_maps_at_08000000_with_entry_at_its_start() {
    let binary = load(fixture());
    assert_eq!(binary.format, "GBA ROM");
    assert_eq!(binary.arch_spec, "ARM:LE:32:v4t");
    assert_eq!(binary.sleigh_language_id(), Some("ARM:LE:32:v4t"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, IMAGE_BASE);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "gba-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "ARM");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "v4t");
    assert_eq!(binary.image_base, IMAGE_BASE);
    assert_eq!(binary.entry_point, IMAGE_BASE);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(section.virtual_address, IMAGE_BASE);
    assert_eq!(section.virtual_size, 0xc8);
    assert_eq!(section.file_offset, 0);
    assert_eq!(section.file_size, 0xc8);
    assert!(section.is_executable && section.is_readable && !section.is_writable);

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
        Some(&[0x2e, 0x00, 0x00, 0xea][..])
    );
    assert_eq!(
        binary.view_bytes(IMAGE_BASE + 0xc0, 8),
        Some(&[0x2a, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1][..])
    );
    assert_eq!(binary.va_to_file_offset(IMAGE_BASE + 0xc0), Some(0xc0));
}

#[test]
fn gba_refuses_truncated_or_invalid_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.gba".to_string());
    }

    // Corrupt logo byte.
    let mut bad = bytes.clone();
    bad[4] ^= 0xff;
    assert!(LoadedBinary::from_bytes(bad, "bad.gba".to_string()).is_err());

    // Wrong fixed header byte.
    let mut bad = bytes.clone();
    bad[0xb2] = 0;
    let err = LoadedBinary::from_bytes(bad, "bad.gba".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Header-length file with no room beyond it is not accepted as a ROM.
    let mut short = vec![0u8; 0xc0];
    short[4..4 + 156].copy_from_slice(&bytes[4..4 + 156]);
    short[0xb2] = 0x96;
    assert!(LoadedBinary::from_bytes(short, "short.gba".to_string()).is_err());
}
