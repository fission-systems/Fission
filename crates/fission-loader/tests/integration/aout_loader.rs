//! Unix a.out executables (`fixtures/aout/README.md`). The fixture is a
//! hand-built 32-bit i386 OMAGIC image; `objdump -D -b binary -m i386` over
//! its text bytes decodes `mov $0x2a,%eax; ret` after four NOPs.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

const TEXT: [u8; 10] = [0x90, 0x90, 0x90, 0x90, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/aout")
            .join("hello.out"),
    )
    .expect("read a.out fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "hello.out".to_string()).expect("load a.out")
}

fn header(info: u32, text: u32, data: u32, bss: u32, entry: u32, big: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    let fields = [info, text, data, bss, 0, entry, 0, 0];
    for (index, value) in fields.iter().enumerate() {
        let raw = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        bytes[index * 4..index * 4 + 4].copy_from_slice(&raw);
    }
    bytes
}

#[test]
fn an_i386_omagic_aout_maps_text_and_entry() {
    let binary = load(fixture());
    assert_eq!(binary.format, "Unix a.out");
    assert_eq!(binary.arch_spec, "x86:LE:32:default");
    assert_eq!(binary.sleigh_language_id(), Some("x86:LE:32:default"));
    assert!(!binary.is_64bit);
    let spec = binary.load_spec().expect("load spec");
    assert_eq!(spec.image_base, 0);
    assert_eq!(spec.pair.compiler_spec_id.as_str(), "default");
    assert_eq!(spec.source, "aout-loader");
    let architecture = binary.architecture.as_ref().expect("architecture");
    assert_eq!(architecture.processor, "x86");
    assert_eq!(architecture.endian, "little");
    assert_eq!(architecture.bitness, 32);
    assert_eq!(architecture.variant, "default");
    assert_eq!(binary.image_base, 0);
    assert_eq!(binary.entry_point, 4);

    let text = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, 0);
    assert_eq!(text.virtual_size, TEXT.len() as u64);
    assert_eq!(text.file_offset, 32);
    assert_eq!(text.file_size, TEXT.len() as u64);
    assert!(text.is_executable && text.is_readable && text.is_writable);

    let entry = binary
        .functions
        .iter()
        .find(|f| f.name == "entry")
        .expect("entry function");
    assert_eq!(entry.address, 4);
    assert_eq!(entry.kind.as_deref(), Some("entry"));
    assert_eq!(entry.source_section.as_deref(), Some(".text"));
    assert_eq!(binary.view_bytes(0, TEXT.len()), Some(&TEXT[..]));
    assert_eq!(
        binary.view_bytes(4, 6),
        Some(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3][..])
    );
    assert_eq!(binary.va_to_file_offset(4), Some(36));
}

#[test]
fn aout_maps_big_endian_m68k_and_sparc_machines() {
    let mut m68k = header((1 << 16) | 0o407, 4, 0, 0, 0, true);
    m68k.extend_from_slice(&[0x4e, 0x71, 0x4e, 0x75]); // nop; rts (68000)
    let m68k = load(m68k);
    assert_eq!(m68k.arch_spec, "68000:BE:32:default");
    let arch = m68k.architecture.as_ref().unwrap();
    assert_eq!(arch.processor, "68000");
    assert_eq!(arch.endian, "big");

    let mut sparc = header((3 << 16) | 0o410, 4, 2, 4, 0, true);
    sparc.extend_from_slice(&[0x01, 0, 0, 0]); // nop (SPARC)
    sparc.extend_from_slice(&[0xaa, 0xbb]);
    let sparc = load(sparc);
    assert_eq!(sparc.arch_spec, "sparc:BE:32:default");
    let data = sparc.sections.iter().find(|s| s.name == ".data").unwrap();
    let bss = sparc.sections.iter().find(|s| s.name == ".bss").unwrap();
    assert_eq!(data.virtual_address, 4096);
    assert_eq!(data.file_offset, 36);
    assert_eq!(bss.virtual_address, 4098);
    assert_eq!(bss.virtual_size, 4);
}

#[test]
fn aout_refuses_truncated_or_invalid_headers() {
    let bytes = fixture();
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "cut.out".to_string());
    }

    // Machine id says big-endian but the header's fields are little-endian.
    let mut bad = bytes.clone();
    bad[0..4].copy_from_slice(&((2u32 << 16) | 0o407).to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.out".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("MalformedHeader"), "{err}");

    // Unknown machine id is a typed load-spec refusal.
    let mut bad = bytes.clone();
    bad[0..4].copy_from_slice(&((7u32 << 16) | 0o407).to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.out".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("LoadSpecNotFound"), "{err}");

    // Entry outside text.
    let mut bad = bytes.clone();
    bad[20..24].copy_from_slice(&(TEXT.len() as u32).to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.out".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Text/data range past the file.
    let mut bad = bytes.clone();
    bad[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.out".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");

    // Symbol table size past the file.
    let mut bad = bytes.clone();
    bad[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.out".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SymbolTableMalformed"), "{err}");

    // BSS wrapping past 32 bits.
    let mut bad = bytes;
    bad[12..16].copy_from_slice(&0xffff_fff8u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(bad, "bad.out".to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("SectionOutOfBounds"), "{err}");
}
