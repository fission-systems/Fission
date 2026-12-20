//! DARPA CGC executables (`fixtures/cgc/README.md`). The fixture is hand-built
//! from the CGC ELF32-like layout; `objdump -D -b binary -m i386` over its six
//! text bytes prints `mov $0x2a,%eax; ret`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const LOAD_ADDRESS: u64 = 0x0804_8000;
const TEXT: [u8; 6] = [0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/cgc")
            .join("hello.cgc"),
    )
    .expect("read CGC fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.cgc".to_string()).expect("load CGC")
}

#[test]
fn a_cgc_segment_maps_at_its_load_address_and_seeds_the_entry() {
    let binary = load(fixture());
    assert_eq!(binary.format, "CGC");
    assert_eq!(binary.arch_spec, "x86:LE:32:default");
    assert_eq!(binary.sleigh_language_id(), Some("x86:LE:32:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, LOAD_ADDRESS);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "cgc-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "x86");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, LOAD_ADDRESS);
    assert_eq!(binary.entry_point, LOAD_ADDRESS);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(section.virtual_address, LOAD_ADDRESS);
    assert_eq!(section.virtual_size, 0x1000);
    assert_eq!(section.file_offset, 0x100);
    assert_eq!(section.file_size, TEXT.len() as u64);
    assert!(section.is_executable && section.is_readable && !section.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, LOAD_ADDRESS);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(binary.view_bytes(LOAD_ADDRESS, TEXT.len()), Some(&TEXT[..]));
    assert_eq!(binary.va_to_file_offset(LOAD_ADDRESS), Some(0x100));
}

#[test]
fn cgc_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.cgc".to_string());
    }

    // Not the 32-bit little-endian ELF class/data pair.
    for (at, value) in [(4usize, 2u8), (5, 2)] {
        let mut bad = bytes.clone();
        bad[at] = value;
        let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("MalformedHeader"), "{err}");
    }

    // Wrong e_type or e_machine.
    for (at, value) in [(16usize, 3u16), (18, 62)] {
        let mut bad = bytes.clone();
        bad[at..at + 2].copy_from_slice(&value.to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("MalformedHeader"), "{err}");
    }

    // Zero program headers and a too-small program header entry size.
    for (at, value) in [(44usize, 0u16), (42, 16)] {
        let mut bad = bytes.clone();
        bad[at..at + 2].copy_from_slice(&value.to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("MalformedHeader"), "{err}");
    }

    // Program header table beyond the file.
    let mut bad = bytes.clone();
    bad[28..32].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // File size larger than memory size.
    let mut bad = bytes.clone();
    bad[52 + 16..52 + 20].copy_from_slice(&0x2000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // PT_LOAD file range past the file, and memory range wrapping 32 bits.
    let mut bad = bytes.clone();
    bad[52 + 4..52 + 8].copy_from_slice(&0x105u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    let mut bad = bytes.clone();
    bad[52 + 8..52 + 12].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Entry point outside the executable PT_LOAD.
    let mut bad = bytes.clone();
    bad[24..28].copy_from_slice(&0x0900_0000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // No PT_LOAD segment at all.
    let mut bad = bytes;
    bad[52..56].copy_from_slice(&0u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.cgc".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");
}
