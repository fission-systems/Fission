//! Legacy Qualcomm MBN version 3 images (`fixtures/mbn/README.md`). The
//! header names no processor, so it loads with an explicit language.

use fission_core::architecture::ArchitectureDescriptor;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::pipeline::ExplicitLanguage;
use std::path::Path;

const LOAD_VA: u64 = 0x1000;

fn language() -> ExplicitLanguage {
    ExplicitLanguage {
        language_id: "ARM:LE:32:v7".to_string(),
        architecture: ArchitectureDescriptor::new(
            "ARM",
            "little",
            32,
            "v7",
            Some("test".to_string()),
            "test-language",
        ),
        source: "test-explicit-language".to_string(),
    }
}

fn fixture() -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/mbn/hello.mbn"))
        .expect("read fixture")
}

fn load_with_language(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes_with_language(bytes, "hello.mbn".to_string(), &language())
        .expect("load with explicit language")
}

#[test]
fn mbn_maps_code_signature_and_certificate() {
    let binary = load_with_language(fixture());
    assert_eq!(binary.format, "MBN");
    assert_eq!(binary.arch_spec, "ARM:LE:32:v7");
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, LOAD_VA);
    assert_eq!(spec.source, "test-explicit-language");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "ARM");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(binary.image_base, LOAD_VA);
    assert_eq!(binary.entry_point, LOAD_VA);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text");
    assert_eq!(text.virtual_address, LOAD_VA);
    assert_eq!(text.virtual_size, 4);
    assert_eq!(text.file_offset, 40);
    assert_eq!(text.file_size, 4);
    assert!(text.is_executable && text.is_readable && !text.is_writable);

    let signature = binary
        .sections
        .iter()
        .find(|s| s.name == ".signature")
        .expect(".signature");
    assert_eq!(signature.virtual_address, LOAD_VA + 4);
    assert_eq!(signature.virtual_size, 4);
    assert_eq!(signature.file_offset, 44);
    assert!(!signature.is_executable && signature.is_readable && !signature.is_writable);

    let cert = binary
        .sections
        .iter()
        .find(|s| s.name == ".cert")
        .expect(".cert");
    assert_eq!(cert.virtual_address, LOAD_VA + 8);
    assert_eq!(cert.virtual_size, 4);
    assert_eq!(cert.file_offset, 48);
    assert!(!cert.is_executable && cert.is_readable && !cert.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry");
    assert_eq!(entry.address, LOAD_VA);
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(
        binary.view_bytes(LOAD_VA, 4),
        Some(&[0x2a, 0x20, 0x70, 0x47][..])
    );
    assert_eq!(binary.view_bytes(LOAD_VA + 4, 4), Some(&b"SIGN"[..]));
    assert_eq!(binary.view_bytes(LOAD_VA + 8, 4), Some(&b"CERT"[..]));
    assert_eq!(binary.va_to_file_offset(LOAD_VA), Some(40));
}

#[test]
fn mbn_requires_an_explicit_language() {
    let err = LoadedBinary::from_bytes(fixture(), "hello.mbn".to_string())
        .expect_err("no language must fail")
        .to_string();
    assert!(err.contains("LoadSpecNotFound"), "{err}");
}

#[test]
fn mbn_refuses_malformed_headers_and_truncation() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes_with_language(
            bytes[..cut].to_vec(),
            "cut.mbn".to_string(),
            &language(),
        );
    }
    assert!(
        LoadedBinary::from_bytes_with_language(bytes.clone(), "ok.mbn".to_string(), &language())
            .is_ok()
    );

    // Unsupported header version.
    let mut bad = bytes.clone();
    bad[4..8].copy_from_slice(&5u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );

    // image_id out of range.
    let mut bad = bytes.clone();
    bad[0..4].copy_from_slice(&0u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );

    // image_size disagrees with the payload sizes.
    let mut bad = bytes.clone();
    bad[16..20].copy_from_slice(&16u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );

    // Signature pointer disagrees with image_dest + code_size.
    let mut bad = bytes.clone();
    bad[24..28].copy_from_slice(&0x1010u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );

    // Certificate pointer disagrees with sig_ptr + sig_size.
    let mut bad = bytes.clone();
    bad[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );

    // Load address below the minimum.
    let mut bad = bytes.clone();
    bad[12..16].copy_from_slice(&0x80u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );

    // Image extends past the 32-bit address space.
    let mut bad = bytes;
    bad[12..16].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    bad[16..20].copy_from_slice(&17u32.to_le_bytes());
    bad[24..28].copy_from_slice(&0xffff_fff4u32.to_le_bytes());
    bad[32..36].copy_from_slice(&0xffff_fff8u32.to_le_bytes());
    bad[36..40].copy_from_slice(&9u32.to_le_bytes());
    assert!(
        LoadedBinary::from_bytes_with_language(bad, "bad.mbn".to_string(), &language()).is_err()
    );
}
