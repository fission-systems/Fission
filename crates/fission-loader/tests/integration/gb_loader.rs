//! Game Boy cartridge ROMs (`fixtures/gb/README.md`). The fixture is hand-built
//! from the Game Boy header layout; `objdump -D -b binary -m z80` over the
//! three entry bytes prints `ld a,0x2a; ret` (encodings shared with SM83).

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const ENTRY: u64 = 0x100;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/gb")
            .join("hello.gb"),
    )
    .expect("read GB fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.gb".to_string()).expect("load GB")
}

#[test]
fn a_gb_rom_maps_at_zero_with_entry_at_0100() {
    let binary = load(fixture());
    assert_eq!(binary.format, "GB ROM");
    assert_eq!(binary.arch_spec, "SM83:LE:16:default");
    assert_eq!(binary.sleigh_language_id(), Some("SM83:LE:16:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "gb-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "SM83");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 16);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, 0);
    assert_eq!(binary.entry_point, ENTRY);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(section.virtual_address, 0);
    assert_eq!(section.virtual_size, 0x150);
    assert_eq!(section.file_offset, 0);
    assert_eq!(section.file_size, 0x150);
    assert!(section.is_executable && section.is_readable && !section.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, ENTRY);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(binary.view_bytes(ENTRY, 3), Some(&[0x3e, 0x2a, 0xc9][..]));
    assert_eq!(binary.va_to_file_offset(ENTRY), Some(0x100));
}

#[test]
fn gb_refuses_truncated_or_invalid_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.gb".to_string());
    }

    // Corrupt logo byte.
    let mut bad = bytes.clone();
    bad[0x104] ^= 0xff;
    assert!(LoadedBinary::from_bytes(bad, "bad.gb".to_string()).is_err());

    // One byte short of the 0x150-byte header area.
    assert!(LoadedBinary::from_bytes(bytes[..0x14f].to_vec(), "short.gb".to_string()).is_err());
}

#[test]
fn gb_accepts_a_rom_larger_than_the_header() {
    let mut bytes = fixture();
    bytes.extend_from_slice(&[0u8; 0x100]);
    let binary = load(bytes);
    assert_eq!(binary.sections[0].virtual_size, 0x250);
}
