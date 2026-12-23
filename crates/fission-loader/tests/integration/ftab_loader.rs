//! Apple C4000 GNS1 segment images and FTAB firmware containers
//! (`fixtures/gns1/README.md`, `fixtures/ftab/README.md`). Neither format
//! names a processor, so both load with an explicit language.

use fission_core::architecture::ArchitectureDescriptor;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::pipeline::ExplicitLanguage;
use std::path::Path;

const TEXT_VA: u64 = 0x1000_0000;
const DATA_VA: u64 = 0x1500_0100;

fn language() -> ExplicitLanguage {
    ExplicitLanguage {
        language_id: "ARC:LE:32:ARCompact".to_string(),
        architecture: ArchitectureDescriptor::new(
            "ARC",
            "little",
            32,
            "ARCompact",
            Some("test".to_string()),
            "test-language",
        ),
        source: "test-explicit-language".to_string(),
    }
}

fn fixture(dir: &str, name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(dir)
            .join(name),
    )
    .expect("read fixture")
}

fn load_with_language(bytes: Vec<u8>, name: &str) -> LoadedBinary {
    LoadedBinary::from_bytes_with_language(bytes, name.to_string(), &language())
        .expect("load with explicit language")
}

#[test]
fn gns1_maps_translated_segments_and_entries_in_the_lowest_region_text() {
    let binary = load_with_language(fixture("gns1", "hello.gns1"), "hello.gns1");
    assert_eq!(binary.format, "GNS1");
    assert_eq!(binary.arch_spec, "ARC:LE:32:ARCompact");
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, TEXT_VA);
    assert_eq!(spec.source, "test-explicit-language");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "ARC");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(binary.image_base, TEXT_VA);
    assert_eq!(binary.entry_point, TEXT_VA);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == "region_a_text_0")
        .expect("region_a_text_0");
    assert_eq!(text.virtual_address, TEXT_VA);
    assert_eq!(text.virtual_size, 0x40);
    assert_eq!(text.file_offset, 0x64);
    assert_eq!(text.file_size, 0x40);
    assert!(text.is_executable && text.is_readable && !text.is_writable);

    let data = binary
        .sections
        .iter()
        .find(|s| s.name == "region_b_data_1")
        .expect("region_b_data_1");
    assert_eq!(data.virtual_address, DATA_VA);
    assert_eq!(data.virtual_size, 0x10);
    assert_eq!(data.file_offset, 0xa4);
    assert!(!data.is_executable && data.is_readable && data.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry");
    assert_eq!(entry.address, TEXT_VA);
    assert_eq!(entry.source_section.as_deref(), Some("region_a_text_0"));
    assert_eq!(binary.view_bytes(TEXT_VA, 9), Some(&b"GNS1-TEXT"[..]));
    assert_eq!(binary.view_bytes(DATA_VA, 10), Some(&b"GNS1-DATA!"[..]));
    assert_eq!(binary.va_to_file_offset(TEXT_VA), Some(0x64));
}

#[test]
fn ftab_maps_entries_and_the_embedded_gns1_image() {
    let binary = load_with_language(fixture("ftab", "hello.ftab"), "hello.ftab");
    assert_eq!(binary.format, "FTAB");
    assert_eq!(binary.arch_spec, "ARC:LE:32:ARCompact");
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0);
    assert_eq!(spec.source, "test-explicit-language");
    assert_eq!(binary.image_base, 0);
    assert_eq!(binary.entry_point, TEXT_VA);

    let header = binary
        .sections
        .iter()
        .find(|s| s.name == ".ftab_header")
        .expect(".ftab_header");
    assert_eq!(header.virtual_address, 0);
    assert_eq!(header.file_size, 0x30);
    let entries = binary
        .sections
        .iter()
        .find(|s| s.name == ".ftab_entries")
        .expect(".ftab_entries");
    assert_eq!(entries.virtual_address, 0x30);
    assert_eq!(entries.file_size, 0x20);
    let rkos = binary
        .sections
        .iter()
        .find(|s| s.name == ".ftab_rkos_0")
        .expect(".ftab_rkos_0");
    assert_eq!(rkos.virtual_address, 0x70);
    assert_eq!(rkos.file_offset, 0x70);
    assert_eq!(rkos.file_size, 0x10);
    assert!(rkos.is_executable && rkos.is_readable && !rkos.is_writable);
    let gns1_chunk = binary
        .sections
        .iter()
        .find(|s| s.name == ".ftab_GNS1_1")
        .expect(".ftab_GNS1_1");
    assert_eq!(gns1_chunk.virtual_address, 0x80);
    assert_eq!(gns1_chunk.file_offset, 0x80);
    assert_eq!(gns1_chunk.file_size, 0xb4);
    assert!(!gns1_chunk.is_executable);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == "region_a_text_0")
        .expect("region_a_text_0");
    assert_eq!(text.virtual_address, TEXT_VA);
    assert_eq!(text.file_offset, 0xe4);
    let data = binary
        .sections
        .iter()
        .find(|s| s.name == "region_b_data_1")
        .expect("region_b_data_1");
    assert_eq!(data.virtual_address, DATA_VA);
    assert_eq!(data.file_offset, 0x124);
    assert_eq!(binary.view_bytes(TEXT_VA, 9), Some(&b"GNS1-TEXT"[..]));
    assert_eq!(binary.view_bytes(DATA_VA, 10), Some(&b"GNS1-DATA!"[..]));
    assert_eq!(binary.va_to_file_offset(TEXT_VA), Some(0xe4));

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry");
    assert_eq!(entry.address, TEXT_VA);
    assert_eq!(entry.source_section.as_deref(), Some("region_a_text_0"));
}

#[test]
fn gns1_and_ftab_require_an_explicit_language() {
    for (dir, name) in [("gns1", "hello.gns1"), ("ftab", "hello.ftab")] {
        let err = LoadedBinary::from_bytes(fixture(dir, name), name.to_string())
            .expect_err("no language must fail")
            .to_string();
        assert!(err.contains("LoadSpecNotFound"), "{name}: {err}");
    }
}

#[test]
fn gns1_and_ftab_refuse_malformed_tables() {
    let bytes = fixture("gns1", "hello.gns1");
    for cut in 0..bytes.len().min(0x70) {
        let _ = LoadedBinary::from_bytes_with_language(
            bytes[..cut].to_vec(),
            "cut.gns1".to_string(),
            &language(),
        );
    }
    assert!(
        LoadedBinary::from_bytes_with_language(bytes.clone(), "ok.gns1".to_string(), &language())
            .is_ok()
    );

    // First segment paddr in an unknown region.
    let mut bad = bytes.clone();
    let unknown = 0x1000_0000u32;
    bad[4..8].copy_from_slice(&unknown.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.gns1".to_string(), &language()).is_err()
    );

    // data_start below 0x64.
    let mut bad = bytes.clone();
    bad[8..12].copy_from_slice(&0x20u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.gns1".to_string(), &language()).is_err()
    );

    // Segment extends past the image.
    let mut bad = bytes.clone();
    bad[12..16].copy_from_slice(&0x100u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.gns1".to_string(), &language()).is_err()
    );

    // Non-zero table padding between the terminator and data_start.
    let mut bad = bytes;
    bad[0x30] = 1;
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.gns1".to_string(), &language()).is_err()
    );

    let ftab = fixture("ftab", "hello.ftab");
    // Count zero / reserved nonzero.
    let mut bad = ftab.clone();
    bad[0x28..0x2c].copy_from_slice(&0u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.ftab".to_string(), &language()).is_err()
    );
    let mut bad = ftab.clone();
    bad[0x2c..0x30].copy_from_slice(&1u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.ftab".to_string(), &language()).is_err()
    );

    // Non-printable tag, entry range past file, and malformed GNS1 payload.
    let mut bad = ftab.clone();
    bad[0x30] = 0x01;
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.ftab".to_string(), &language()).is_err()
    );
    let mut bad = ftab.clone();
    bad[0x38..0x3c].copy_from_slice(&0x1000u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.ftab".to_string(), &language()).is_err()
    );
    let mut bad = ftab;
    bad[0x80 + 4..0x80 + 8].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.ftab".to_string(), &language()).is_err()
    );
}
