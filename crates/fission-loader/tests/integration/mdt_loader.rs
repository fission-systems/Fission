//! Qualcomm MDT layout descriptors and split `.bNN` parts
//! (`fixtures/mdt/README.md`). The fixture is hand-built from the Linux
//! `qcom_mdt` layout; `llvm-mc --disassemble --triple=armv7-none-eabi` over
//! `hello.b00` prints `mov r0, #42; bx lr`.

use fission_loader::loader::LoadedBinary;
use std::path::{Path, PathBuf};

const CODE_VA: u64 = 0x8000_0000;
const SIGN_VA: u64 = 0x8000_1000;
const CODE: [u8; 8] = [0x2a, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1];
const SIGNATURE: &[u8] = b"MDT-AUTH-HEADER\x00";

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/mdt")
}

fn fixture_path() -> PathBuf {
    fixture_dir().join("hello.mdt")
}

fn fixture() -> Vec<u8> {
    std::fs::read(fixture_path()).expect("read MDT fixture")
}

fn load_path(bytes: Vec<u8>, path: &Path) -> Result<LoadedBinary, String> {
    LoadedBinary::from_bytes(bytes, path.to_string_lossy().into_owned()).map_err(|e| e.to_string())
}

#[test]
fn mdt_maps_split_sibling_parts_and_translates_the_entry() {
    let binary = LoadedBinary::from_file(fixture_path()).expect("load MDT");
    assert_eq!(binary.format, "MDT");
    assert_eq!(binary.arch_spec, "ARM:LE:32:v8");
    assert_eq!(binary.sleigh_language_id(), Some("ARM:LE:32:v8"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.format, "MDT");
    assert_eq!(spec.image_base, CODE_VA);
    assert_eq!(spec.source, "mdt-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "ARM");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "v8");
    assert_eq!(binary.image_base, CODE_VA);
    assert_eq!(binary.entry_point, CODE_VA);

    let code = binary
        .sections
        .iter()
        .find(|s| s.name == "hello.b00")
        .expect("hello.b00 section");
    assert_eq!(code.virtual_address, CODE_VA);
    assert_eq!(code.virtual_size, 8);
    assert_eq!(code.file_offset, 0x74);
    assert_eq!(code.file_size, 8);
    assert!(code.is_executable && code.is_readable && !code.is_writable);

    let signature = binary
        .sections
        .iter()
        .find(|s| s.name == "hello.b01")
        .expect("hello.b01 section");
    assert_eq!(signature.virtual_address, SIGN_VA);
    assert_eq!(signature.virtual_size, 16);
    assert_eq!(signature.file_offset, 0x7c);
    assert_eq!(signature.file_size, 16);
    assert!(!signature.is_executable && signature.is_readable && !signature.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, CODE_VA);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some("hello.b00"));
    assert_eq!(binary.view_bytes(CODE_VA, CODE.len()), Some(&CODE[..]));
    assert_eq!(binary.view_bytes(SIGN_VA, SIGNATURE.len()), Some(SIGNATURE));
    assert_eq!(binary.va_to_file_offset(CODE_VA), Some(0x74));
}

#[test]
fn mdt_maps_non_split_parts_without_sibling_files() {
    let mut embedded = fixture();
    let b00 = std::fs::read(fixture_dir().join("hello.b00")).expect("hello.b00");
    let b01 = std::fs::read(fixture_dir().join("hello.b01")).expect("hello.b01");
    let offset0 = embedded.len() as u32;
    embedded.extend_from_slice(&b00);
    let offset1 = embedded.len() as u32;
    embedded.extend_from_slice(&b01);
    // Program headers start at 0x34; p_offset is at +4.
    embedded[0x38..0x3c].copy_from_slice(&offset0.to_le_bytes());
    embedded[0x58..0x5c].copy_from_slice(&offset1.to_le_bytes());

    let binary = load_path(embedded, Path::new("/nonexistent/embedded.mdt"))
        .expect("non-split descriptor loads without sibling files");
    assert_eq!(binary.format, "MDT");
    assert_eq!(binary.entry_point, CODE_VA);
    let code = binary
        .sections
        .iter()
        .find(|s| s.name == "embedded.b00")
        .expect("embedded.b00");
    assert_eq!(code.file_offset, u64::from(offset0));
    assert_eq!(code.file_size, 8);
    let signature = binary
        .sections
        .iter()
        .find(|s| s.name == "embedded.b01")
        .expect("embedded.b01");
    assert_eq!(signature.file_offset, u64::from(offset1));
    assert_eq!(binary.view_bytes(CODE_VA, CODE.len()), Some(&CODE[..]));
    assert_eq!(binary.view_bytes(SIGN_VA, SIGNATURE.len()), Some(SIGNATURE));
}

#[test]
fn mdt_refuses_missing_or_mismatched_split_parts() {
    let bytes = fixture();
    let err = load_path(bytes.clone(), Path::new("/nonexistent/hello.mdt"))
        .expect_err("missing siblings must fail");
    assert!(err.contains("MissingCompanionFile"), "{err}");
    assert!(err.contains("hello.b00"), "{err}");

    let scratch = Scratch::new("mdt-parts");
    std::fs::write(scratch.0.join("hello.mdt"), &bytes).expect("write mdt");
    std::fs::write(scratch.0.join("hello.b00"), &CODE).expect("write b00");
    let err = LoadedBinary::from_file(scratch.0.join("hello.mdt"))
        .expect_err("missing b01 must fail")
        .to_string();
    assert!(err.contains("MissingCompanionFile"), "{err}");
    assert!(err.contains("hello.b01"), "{err}");

    std::fs::write(scratch.0.join("hello.b00"), &CODE[..7]).expect("write short b00");
    std::fs::write(scratch.0.join("hello.b01"), SIGNATURE).expect("write b01");
    let err = LoadedBinary::from_file(scratch.0.join("hello.mdt"))
        .expect_err("mismatched part size must fail")
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");
    assert!(err.contains("hello.b00"), "{err}");
}

#[test]
fn mdt_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    let fixture = fixture_path();
    for cut in 0..bytes.len() {
        let _ = load_path(bytes[..cut].to_vec(), &fixture);
    }

    // Program header table extends past the descriptor file.
    let mut bad = bytes.clone();
    bad[0x2c..0x2e].copy_from_slice(&3u16.to_le_bytes());
    let err = load_path(bad, &fixture)
        .expect_err("table past file")
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // p_filesz larger than p_memsz.
    let mut bad = bytes.clone();
    bad[0x34 + 0x10..0x34 + 0x14].copy_from_slice(&9u32.to_le_bytes());
    let err = load_path(bad, &fixture)
        .expect_err("filesz > memsz")
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Segment virtual range exceeds the 32-bit address space.
    let mut bad = bytes;
    bad[0x34 + 0x08..0x34 + 0x0c].copy_from_slice(&0xffff_fffcu32.to_le_bytes());
    let err = load_path(bad, &fixture)
        .expect_err("address wrap")
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");
}

/// A fresh directory unique to this test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fission-mdt-{}-{}-{test}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
