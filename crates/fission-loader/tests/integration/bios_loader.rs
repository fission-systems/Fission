//! Real-mode PC BIOS flash images (`fixtures/bios/README.md`). The fixture is
//! hand-built from the reset-vector layout; `objdump -D -b binary -m i8086`
//! over the five reset bytes decodes `ljmp $0xf000,$0xe05b`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const RESET_VA: u64 = 0xF_FFF0;
const RESET: [u8; 5] = [0xea, 0x5b, 0xe0, 0x00, 0xf0];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/bios")
            .join("hello.bios"),
    )
    .expect("read BIOS fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.bios".to_string()).expect("load BIOS")
}

#[test]
fn a_bios_image_maps_its_last_64k_at_f0000_and_entries_at_ffff0() {
    let binary = load(fixture());
    assert_eq!(binary.format, "BIOS");
    assert_eq!(binary.arch_spec, "x86:LE:16:Real Mode");
    assert_eq!(binary.sleigh_language_id(), Some("x86:LE:16:Real Mode"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0xF_0000);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "bios-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "x86");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 16);
    assert_eq!(architecture.variant, "Real Mode");
    assert_eq!(binary.image_base, 0xF_0000);
    assert_eq!(binary.entry_point, RESET_VA);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, 0xF_0000);
    assert_eq!(text.virtual_size, 0x10000);
    assert_eq!(text.file_offset, 0);
    assert_eq!(text.file_size, 0x10000);
    assert!(text.is_executable && text.is_readable && !text.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, RESET_VA);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(binary.view_bytes(RESET_VA, 5), Some(&RESET[..]));
    assert_eq!(binary.va_to_file_offset(RESET_VA), Some(0xFFF0));
}

#[test]
fn a_128k_bios_also_maps_the_preceding_64k_at_e0000() {
    let mut bytes = vec![0u8; 0x20000];
    bytes[0] = 0x90;
    let ep = bytes.len() - 0x10000 + 0xfff0;
    bytes[ep..ep + 5].copy_from_slice(&RESET);
    let binary = load(bytes);
    assert_eq!(binary.image_base, 0xE_0000);
    let prev = binary
        .sections
        .iter()
        .find(|s| s.name == ".bios_e000")
        .expect(".bios_e000 section");
    assert_eq!(prev.virtual_address, 0xE_0000);
    assert_eq!(prev.file_offset, 0);
    assert_eq!(prev.file_size, 0x10000);
    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, 0xF_0000);
    assert_eq!(text.file_offset, 0x10000);
    assert_eq!(binary.view_bytes(RESET_VA, 5), Some(&RESET[..]));
    assert_eq!(binary.va_to_file_offset(RESET_VA), Some(ep));
}

#[test]
fn a_near_jump_reset_vector_is_also_accepted() {
    let mut bytes = fixture();
    bytes[0xfff0..0xfff5].copy_from_slice(&[0xe9, 0x00, 0x00, 0, 0]);
    let binary = load(bytes);
    assert_eq!(binary.entry_point, RESET_VA);
}

#[test]
fn bios_refuses_images_that_do_not_match_its_heuristic() {
    let bytes = fixture();

    // First bytes that r2 excludes: 0xcf, 0x7f, MZ, dex.
    for value in [0xcfu8, 0x7f] {
        let mut bad = bytes.clone();
        bad[0] = value;
        assert!(LoadedBinary::from_bytes(bad, "bad.bios".to_string()).is_err());
    }
    let mut bad = bytes.clone();
    bad[0..2].copy_from_slice(b"MZ");
    assert!(LoadedBinary::from_bytes(bad, "bad.bios".to_string()).is_err());
    let mut bad = bytes.clone();
    bad[0..3].copy_from_slice(b"dex");
    assert!(LoadedBinary::from_bytes(bad, "bad.bios".to_string()).is_err());

    // Too small and wrong reset opcode / segment.
    assert!(LoadedBinary::from_bytes(bytes[..0xffff].to_vec(), "short.bios".to_string()).is_err());
    let mut bad = bytes.clone();
    bad[0xfff0] = 0x90;
    assert!(LoadedBinary::from_bytes(bad, "bad.bios".to_string()).is_err());
    let mut bad = bytes;
    bad[0xfff4] = 0x00; // far jump segment no longer F000
    assert!(LoadedBinary::from_bytes(bad, "bad.bios".to_string()).is_err());
}
