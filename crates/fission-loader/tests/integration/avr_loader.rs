//! AVR flash images (`fixtures/avr/README.md`). The fixture is hand-built from
//! the AVR vector/instruction layout; `llvm-mc --disassemble --triple=avr
//! -mcpu=atmega328p` decodes the vectors as `rjmp` targets and the code as
//! `ldi r16, 42; ret`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const VECTORS: [u8; 8] = [0x0f, 0xc0, 0x16, 0xc0, 0x17, 0xc0, 0x18, 0xc0];
const CODE: [u8; 4] = [0x0a, 0xe2, 0x08, 0x95];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/avr")
            .join("hello.avr"),
    )
    .expect("read AVR fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.avr".to_string()).expect("load AVR")
}

#[test]
fn an_avr_image_maps_at_zero_and_entries_at_the_reset_target() {
    let binary = load(fixture());
    assert_eq!(binary.format, "AVR ROM");
    assert_eq!(binary.arch_spec, "avr8:LE:16:default");
    assert_eq!(binary.sleigh_language_id(), Some("avr8:LE:16:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "gcc");
    assert_eq!(spec.source, "avr-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "avr8");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 16);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, 0);
    assert_eq!(binary.entry_point, 0x20);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(section.virtual_address, 0);
    assert_eq!(section.virtual_size, 0x40);
    assert_eq!(section.file_offset, 0);
    assert_eq!(section.file_size, 0x40);
    assert!(section.is_executable && section.is_readable && !section.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, 0x20);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(binary.view_bytes(0, VECTORS.len()), Some(&VECTORS[..]));
    assert_eq!(binary.view_bytes(0x20, CODE.len()), Some(&CODE[..]));
    assert_eq!(binary.va_to_file_offset(0x20), Some(0x20));
}

#[test]
fn avr_accepts_jmp_vectors_with_four_byte_entries() {
    // Four JMP vectors at 0, 4, 8, 12, each targeting byte 0x100.
    let mut bytes = vec![0u8; 0x110];
    for entry in 0..4usize {
        let at = entry * 4;
        bytes[at..at + 2].copy_from_slice(&0x940cu16.to_le_bytes());
        bytes[at + 2..at + 4].copy_from_slice(&0x0080u16.to_le_bytes()); // target word 0x80 -> byte 0x100
    }
    bytes[0x100..0x104].copy_from_slice(&CODE);
    let binary = load(bytes);
    assert_eq!(binary.entry_point, 0x100);
    assert_eq!(binary.image_base, 0);
}

#[test]
fn avr_refuses_invalid_or_truncated_vector_tables() {
    let bytes = fixture();
    // Selected truncations before and inside the vector table.
    for cut in [0usize, 1, 2, 7, 8, 16, 31] {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.avr".to_string());
    }
    assert!(LoadedBinary::from_bytes(bytes[..31].to_vec(), "short.avr".to_string()).is_err());

    // Corrupt vector table (non-jump at offset 2).
    let mut bad = bytes.clone();
    bad[2..4].fill(0);
    assert!(LoadedBinary::from_bytes(bad, "bad.avr".to_string()).is_err());

    // Reset target outside the image: RJMP with k = 0x7ff from offset 0.
    let mut bad = bytes.clone();
    bad[0..2].copy_from_slice(&0xc7ffu16.to_le_bytes());
    assert!(LoadedBinary::from_bytes(bad, "bad.avr".to_string()).is_err());

    // First vector target zero is not a valid reset entry.
    let mut bad = vec![0u8; 0x40];
    bad[0..2].copy_from_slice(&0xcffe_u16.to_le_bytes()); // rjmp -2 -> target 0
    assert!(LoadedBinary::from_bytes(bad, "bad.avr".to_string()).is_err());
}
