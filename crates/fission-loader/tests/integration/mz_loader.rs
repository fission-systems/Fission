//! DOS MZ executables (`fixtures/mz/README.md`). The fixture is hand-built
//! from the DOS EXE header layout; after the loader adds the load segment
//! 0x1000 to the one relocation word, `objdump -D -b binary -m i8086` over
//! the 0x20-byte image prints `mov $0x1000,%ax; mov %ax,%ds; mov $0x14,%dx;
//! mov $0x9,%ah; int $0x21; mov $0x4c00,%ax; int $0x21`.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/mz")
            .join("hello_mz.exe"),
    )
    .expect("read MZ fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello_mz.exe".to_string()).expect("load MZ")
}

#[test]
fn an_mz_image_loads_as_real_mode_with_its_relocation_applied() {
    let binary = load(fixture());
    assert_eq!(binary.format, "MZ");
    assert_eq!(binary.arch_spec, "x86:LE:16:Real Mode");
    assert_eq!(binary.sleigh_language_id(), Some("x86:LE:16:Real Mode"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0x1_0000);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "mz-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "x86");
    assert_eq!(architecture.bitness, 16);
    assert_eq!(architecture.variant, "Real Mode");
    assert_eq!(binary.image_base, 0x1_0000);
    assert_eq!(binary.entry_point, 0x1_0000);

    let section = binary
        .sections
        .iter()
        .find(|s| s.name == "dos_image")
        .unwrap();
    assert_eq!(section.virtual_address, 0x1_0000);
    assert_eq!(section.virtual_size, 0x20);
    assert_eq!(section.file_offset, 0x40);
    assert_eq!(section.file_size, 0x20);
    assert!(section.is_executable && section.is_readable && section.is_writable);

    // The entry function is seeded at CS:IP, and the relocation target is
    // the word at image offset 1, so `mov ax, 0x0000` became `mov ax, 0x1000`.
    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, 0x1_0000);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(
        binary.view_bytes(0x1_0000, 4),
        Some(&[0xb8, 0x00, 0x10, 0x8e][..])
    );
    assert_eq!(binary.va_to_file_offset(0x1_0001), Some(0x41));

    assert_eq!(binary.relocations.len(), 1);
    let reloc = &binary.relocations[0];
    assert_eq!(reloc.address, 0x1_0001);
    assert_eq!(reloc.r_type, 1);
    assert_eq!(reloc.size, 2);
    assert_eq!(reloc.symbol_name, None);
}

#[test]
fn mz_entry_is_cs_ip_relative_to_the_load_segment() {
    let mut bytes = fixture();
    // 0001:0004 -> 0x10000 + 0x10 + 4 = 0x10014, inside the 0x20-byte image.
    bytes[0x14..0x16].copy_from_slice(&4u16.to_le_bytes());
    bytes[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
    let binary = load(bytes);
    assert_eq!(binary.entry_point, 0x1_0014);
    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, 0x1_0014);
}

#[test]
fn mz_refuses_truncated_or_out_of_bounds_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.exe".to_string());
    }

    // Last page size above a 512-byte page, and a zero page count.
    for (at, value) in [(0x02usize, 513u16), (0x04, 0)] {
        let mut bad = bytes.clone();
        bad[at..at + 2].copy_from_slice(&value.to_le_bytes());
        let err = LoadedBinary::from_bytes(bad, "bad.exe".to_string())
            .expect_err("invalid page fields must be refused")
            .to_string();
        assert!(
            err.contains("MalformedHeader") || err.contains("SectionOutOfBounds"),
            "{err}"
        );
    }

    // Declared file size greater than the file.
    let mut bad = bytes.clone();
    bad[0x02..0x04].copy_from_slice(&0x61u16.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.exe".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Header extends to or past the declared file size.
    let mut bad = bytes.clone();
    bad[0x08..0x0a].copy_from_slice(&6u16.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.exe".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Relocation table runs past the header.
    let mut bad = bytes.clone();
    bad[0x06..0x08].copy_from_slice(&0xffffu16.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.exe".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // A relocation target whose 2-byte word runs past the 0x20-byte image.
    let mut bad = bytes.clone();
    bad[0x1e..0x20].copy_from_slice(&0x1fu16.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.exe".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Entry CS:IP outside the image.
    let mut bad = bytes.clone();
    bad[0x14..0x16].copy_from_slice(&0x20u16.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.exe".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");
}
