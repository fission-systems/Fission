//! Nintendo GameCube/Wii DOL executables (`fixtures/dol/README.md`). The
//! fixture is hand-built from the big-endian DOL header layout; `objdump -D -b
//! binary -m powerpc:common --endian=big` over its 8 text bytes prints
//! `li r3,42; blr`.

use fission_loader::loader::LoadedBinary;
use fission_loader::loader::pipeline::LoaderPipeline;
use std::path::Path;

const TEXT_ADDRESS: u64 = 0x8000_3100;
const TEXT: [u8; 8] = [0x38, 0x60, 0x00, 0x2a, 0x4e, 0x80, 0x00, 0x20];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/dol")
            .join("hello.dol"),
    )
    .expect("read DOL fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.dol".to_string()).expect("load DOL")
}

#[test]
fn a_dol_maps_text_at_its_address_and_seeds_the_entry() {
    let binary = load(fixture());
    assert_eq!(binary.format, "DOL");
    assert_eq!(binary.arch_spec, "PowerPC:BE:32:default");
    assert_eq!(binary.sleigh_language_id(), Some("PowerPC:BE:32:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, TEXT_ADDRESS);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "dol-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "PowerPC");
    assert_eq!(architecture.endian, "big");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, TEXT_ADDRESS);
    assert_eq!(binary.entry_point, TEXT_ADDRESS);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == "text_0")
        .expect("text_0 section");
    assert_eq!(section.virtual_address, TEXT_ADDRESS);
    assert_eq!(section.virtual_size, TEXT.len() as u64);
    assert_eq!(section.file_offset, 0x100);
    assert_eq!(section.file_size, TEXT.len() as u64);
    assert!(section.is_executable && section.is_readable && !section.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, TEXT_ADDRESS);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some("text_0"));
    assert_eq!(binary.view_bytes(TEXT_ADDRESS, TEXT.len()), Some(&TEXT[..]));
    assert_eq!(binary.va_to_file_offset(TEXT_ADDRESS), Some(0x100));
}

#[test]
fn a_dol_maps_data_and_bss_with_their_permissions() {
    let mut bytes = fixture();
    let put = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    };
    // data_0 at file offset 0x108, address 0x80003200, size 4.
    put(&mut bytes, 0x1c, 0x108);
    put(&mut bytes, 0x64, 0x8000_3200);
    put(&mut bytes, 0xac, 4);
    bytes.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    // BSS at 0x80003210, size 0x20.
    put(&mut bytes, 0xd8, 0x8000_3210);
    put(&mut bytes, 0xdc, 0x20);
    let binary = load(bytes);

    let data = binary
        .sections
        .iter()
        .find(|s| s.name == "data_0")
        .expect("data_0 section");
    assert_eq!(data.virtual_address, 0x8000_3200);
    assert_eq!(data.file_offset, 0x108);
    assert_eq!(data.file_size, 4);
    assert!(!data.is_executable && data.is_readable && data.is_writable);
    assert_eq!(
        binary.view_bytes(0x8000_3200, 4),
        Some(&[0x11, 0x22, 0x33, 0x44][..])
    );

    let bss = binary
        .sections
        .iter()
        .find(|s| s.name == ".bss")
        .expect(".bss section");
    assert_eq!(bss.virtual_address, 0x8000_3210);
    assert_eq!(bss.virtual_size, 0x20);
    assert_eq!(bss.file_size, 0);
    assert!(!bss.is_executable && bss.is_readable && bss.is_writable);
}

#[test]
fn dol_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.dol".to_string());
    }

    // Text size larger than the file.
    let mut bad = bytes.clone();
    bad[0x90..0x94].copy_from_slice(&9u32.to_be_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.dol".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Text address plus size wraps past the 32-bit address space.
    let mut bad = bytes.clone();
    bad[0x48..0x4c].copy_from_slice(&0xffff_fffeu32.to_be_bytes());
    bad[0x90..0x94].copy_from_slice(&8u32.to_be_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.dol".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Entry point outside every text section.
    let mut bad = bytes.clone();
    bad[0xe0..0xe4].copy_from_slice(&0x8000_3200u32.to_be_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.dol".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // BSS address plus size wraps past the 32-bit address space.
    let mut bad = bytes.clone();
    bad[0xd8..0xdc].copy_from_slice(&0xffff_fff0u32.to_be_bytes());
    bad[0xdc..0xe0].copy_from_slice(&0x20u32.to_be_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.dol".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // No text section at all is not a DOL.
    let mut bad = bytes.clone();
    bad[0x00..0x1c].fill(0);
    bad[0x48..0x64].fill(0);
    bad[0x90..0xac].fill(0);
    assert!(LoadedBinary::from_bytes(bad, "bad.dol".to_string()).is_err());

    // A text section inside the 0x100-byte header is malformed.
    let mut bad = bytes;
    bad[0x00..0x04].copy_from_slice(&0xe0u32.to_be_bytes());
    assert!(LoadedBinary::from_bytes(bad, "bad.dol".to_string()).is_err());
}

/// A DOL has no magic, so routing has to check the header whole: every text
/// file longer than the header has non-zero words where the section tables are.
#[test]
fn a_text_file_is_not_routed_to_the_dol_loader() {
    let mut text = b"{\n  \"schema_version\": 2,\n".to_vec();
    while text.len() < 0x555 {
        text.extend_from_slice(b"  \"name\": \"value\",\n");
    }
    assert!(LoaderPipeline::route(&text).is_err());
}

/// An ATmega2560's 57 `jmp` vectors end at 0xe4, so zeroed program memory
/// after them looks like DOL header padding, and the vector words look like DOL
/// text sections far past the end of the file. `avr-gcc` lays a zeroed
/// `PROGMEM` table out this way.
#[test]
fn an_avr_jmp_vector_table_is_not_a_dol() {
    // `jmp __init`, then 56 `jmp __bad_interrupt`, as byte addresses 0x124 and 0x13c.
    let mut avr = [0x0c, 0x94, 0x92, 0x00].to_vec();
    for _ in 0..56 {
        avr.extend_from_slice(&[0x0c, 0x94, 0x9e, 0x00]);
    }
    avr.resize(0x124, 0);
    avr.resize(0x160, 0xff);
    let binary = LoadedBinary::from_bytes(avr, "t.bin".to_string()).expect("AVR image loads");
    assert_eq!(binary.format, "AVR ROM");
    assert_eq!(binary.entry_point, 0x124);
}
