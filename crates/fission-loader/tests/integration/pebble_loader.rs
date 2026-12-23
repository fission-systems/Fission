//! Pebble app process images (`fixtures/pebble/README.md`). The fixture is
//! hand-built from the Pebble process-info header layout; `llvm-mc
//! --disassemble --triple=thumbv7-none-eabi` over its four code bytes prints
//! `movs r0, #42; bx lr`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const ENTRY: u64 = 0x80;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/pebble")
            .join("hello.pbapp"),
    )
    .expect("read Pebble fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.pbapp".to_string()).expect("load Pebble app")
}

#[test]
fn a_pebble_app_maps_at_zero_and_marks_the_thumb_entry() {
    let binary = load(fixture());
    assert_eq!(binary.format, "Pebble App");
    assert_eq!(binary.arch_spec, "ARM:LE:32:v7");
    assert_eq!(binary.sleigh_language_id(), Some("ARM:LE:32:v7"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "pebble-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "ARM");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "v7");
    assert_eq!(binary.image_base, 0);
    assert_eq!(binary.entry_point, ENTRY);
    assert!(binary.holds_low_bit_mode_code());
    assert!(binary.runs_in_low_bit_mode(ENTRY));
    assert!(binary.decodes_in_low_bit_mode(ENTRY));

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(section.virtual_address, 0);
    assert_eq!(section.virtual_size, 0x84);
    assert_eq!(section.file_offset, 0);
    assert_eq!(section.file_size, 0x84);
    assert!(section.is_executable && section.is_readable && section.is_writable);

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
    assert_eq!(binary.va_to_file_offset(ENTRY), Some(0x80));
}

#[test]
fn pebble_refuses_truncated_or_invalid_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.pbapp".to_string());
    }

    // Corrupt magic.
    let mut bad = bytes.clone();
    bad[0] ^= 0xff;
    assert!(LoadedBinary::from_bytes(bad, "bad.pbapp".to_string()).is_err());

    // app_size below the header, or past the file.
    for value in [0x7fu16, 0x85] {
        let mut bad = bytes.clone();
        bad[0x0e..0x10].copy_from_slice(&value.to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.pbapp".to_string())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("MalformedHeader") || err.contains("SectionOutOfBounds"),
            "{err}"
        );
    }

    // Entry inside the header or at/past app_size.
    for value in [0x7eu32, 0x84] {
        let mut bad = bytes.clone();
        bad[0x10..0x14].copy_from_slice(&value.to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.pbapp".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("SectionOutOfBounds"), "{err}");
    }
}

#[test]
fn pebble_ignores_trailing_bytes_after_app_size() {
    let mut bytes = fixture();
    bytes.extend_from_slice(&[0xaa; 16]);
    let binary = load(bytes);
    assert_eq!(binary.sections[0].file_size, 0x84);
    assert_eq!(binary.data.as_slice().len(), 0x84 + 16);
}
