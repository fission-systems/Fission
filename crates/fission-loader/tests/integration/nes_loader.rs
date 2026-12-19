//! NES iNES / NROM images (`fixtures/nes/README.md`). The fixture is
//! hand-built from the iNES/NROM-128 layout; the 6502 opcode table gives
//! `a9 2a` = `LDA #$2A` and `60` = `RTS`, with reset vector 0x8000.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const PRG_BASE: u64 = 0x8000;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/nes")
            .join("hello.nes"),
    )
    .expect("read NES fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.nes".to_string()).expect("load NES")
}

#[test]
fn a_nes_nrom16k_maps_prg_at_8000_and_mirror_at_c000() {
    let binary = load(fixture());
    assert_eq!(binary.format, "NES ROM");
    assert_eq!(binary.arch_spec, "6502:LE:16:default");
    assert_eq!(binary.sleigh_language_id(), Some("6502:LE:16:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, PRG_BASE);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "nes-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "6502");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 16);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, PRG_BASE);
    assert_eq!(binary.entry_point, PRG_BASE);

    let prg0 = binary
        .sections
        .iter()
        .find(|s| s.name == ".prg0")
        .expect(".prg0 section");
    assert_eq!(prg0.virtual_address, PRG_BASE);
    assert_eq!(prg0.virtual_size, 0x4000);
    assert_eq!(prg0.file_offset, 16);
    assert_eq!(prg0.file_size, 0x4000);
    assert!(prg0.is_executable && prg0.is_readable && !prg0.is_writable);

    let prg1 = binary
        .sections
        .iter()
        .find(|s| s.name == ".prg1")
        .expect(".prg1 section");
    assert_eq!(prg1.virtual_address, 0xc000);
    assert_eq!(prg1.file_offset, 16);
    assert_eq!(prg1.file_size, 0x4000);
    assert!(prg1.is_executable && prg1.is_readable && !prg1.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, PRG_BASE);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".prg0"));
    assert_eq!(
        binary.view_bytes(PRG_BASE, 3),
        Some(&[0xa9, 0x2a, 0x60][..])
    );
    assert_eq!(binary.view_bytes(0xc000, 3), Some(&[0xa9, 0x2a, 0x60][..]));
    assert_eq!(binary.va_to_file_offset(PRG_BASE), Some(16));
}

#[test]
fn a_nes_nrom256_with_trainer_and_chr_maps_all_regions() {
    let mut bytes = vec![0u8; 16 + 0x200 + 0x8000 + 0x2000];
    bytes[0..4].copy_from_slice(b"NES\x1a");
    bytes[4] = 2; // 32 KiB PRG
    bytes[5] = 1; // 8 KiB CHR ROM
    bytes[6] = 0x04; // trainer present
    let prg = 16 + 0x200;
    bytes[prg..prg + 3].copy_from_slice(&[0xa9, 0x2a, 0x60]);
    bytes[prg + 0x7ffc..prg + 0x7ffe].copy_from_slice(&0x8000u16.to_le_bytes());
    let chr = prg + 0x8000;
    bytes[chr..chr + 4].copy_from_slice(b"CHR!");
    let binary = load(bytes);

    assert_eq!(binary.image_base, 0);
    assert_eq!(binary.entry_point, 0x8000);
    let trainer = binary
        .sections
        .iter()
        .find(|s| s.name == ".trainer")
        .expect(".trainer");
    assert_eq!(trainer.virtual_address, 0x7000);
    assert_eq!(trainer.file_offset, 16);
    let prg_section = binary
        .sections
        .iter()
        .find(|s| s.name == ".prg")
        .expect(".prg");
    assert_eq!(prg_section.virtual_address, 0x8000);
    assert_eq!(prg_section.file_offset, prg as u64);
    assert_eq!(prg_section.file_size, 0x8000);
    let chr_section = binary
        .sections
        .iter()
        .find(|s| s.name == ".chr")
        .expect(".chr");
    assert_eq!(chr_section.virtual_address, 0);
    assert_eq!(chr_section.file_offset, chr as u64);
    assert_eq!(chr_section.file_size, 0x2000);
    assert_eq!(binary.view_bytes(0, 4), Some(&b"CHR!"[..]));
    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry");
    assert_eq!(entry.source_section.as_deref(), Some(".prg"));
}

#[test]
fn nes_refuses_truncated_or_invalid_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.nes".to_string());
    }

    // Corrupt magic.
    let mut bad = bytes.clone();
    bad[0] ^= 0xff;
    assert!(LoadedBinary::from_bytes(bad, "bad.nes".to_string()).is_err());

    // Non-NROM mapper is refused by number.
    let mut bad = bytes.clone();
    bad[6] = 0x10;
    let err = LoadedBinary::from_bytes(bad, "bad.nes".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("UnsupportedFormat"), "{err}");

    // Invalid PRG/CHR bank counts.
    for (at, value) in [(4usize, 0u8), (4, 3), (5, 2)] {
        let mut bad = bytes.clone();
        bad[at] = value;
        let err = LoadedBinary::from_bytes(bad, "bad.nes".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("MalformedHeader"), "{err}");
    }

    // Truncated PRG.
    let err = LoadedBinary::from_bytes(bytes[..bytes.len() - 1].to_vec(), "short.nes".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Reset vector outside PRG space.
    let mut bad = bytes;
    bad[16 + 0x3ffc..16 + 0x3ffe].copy_from_slice(&0x7fffu16.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.nes".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");
}

#[test]
fn a_mirror_reset_vector_selects_the_mirror_section() {
    let mut bytes = fixture();
    bytes[16 + 0x3ffc..16 + 0x3ffe].copy_from_slice(&0xc000u16.to_le_bytes());
    let binary = load(bytes);
    assert_eq!(binary.entry_point, 0xc000);
    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry");
    assert_eq!(entry.source_section.as_deref(), Some(".prg1"));
}
