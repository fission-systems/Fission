//! A Mach-O whose filetype is `MH_KEXT_BUNDLE` takes the ordinary Mach-O path:
//! symbols, imports and no entry point. The fixture is a linked bundle with its
//! filetype patched, **not a real kext** (see `tests/fixtures/macho/README.md`),
//! so this is mechanical evidence about the filetype only.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

#[test]
fn a_kext_filetype_loads_with_the_symbols_llvm_nm_lists() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/macho/kext_like_x86_64.kext");
    let bytes = std::fs::read(&path).expect("read fixture");
    assert_eq!(
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        0xb,
        "MH_KEXT_BUNDLE"
    );
    let binary = LoadedBinary::from_bytes(bytes, "k.kext".into()).expect("load kext-like");
    let defined = |name: &str| {
        binary
            .functions
            .iter()
            .find(|f| f.name == name && !f.is_import)
            .map(|f| (f.address, f.is_export))
    };
    // `llvm-nm -m`: `_kext_start` at 0x480 and `_kext_stop` at 0x4c0, external.
    assert_eq!(defined("kext_start"), Some((0x480, true)));
    assert_eq!(defined("kext_stop"), Some((0x4c0, true)));
    assert!(
        binary
            .functions
            .iter()
            .any(|f| f.name == "ext_helper" && f.is_import),
        "the undefined external is an import"
    );
    assert_eq!(binary.entry_point, 0, "a kext has no LC_MAIN");
}

/// A minimal x86-64 Mach-O: one `__DATA` segment at `0x1000` holding a `__got`
/// of two slots, two undefined symbols, and three `LC_DYSYMTAB` external
/// relocations (two bind a slot to a symbol, one is local). Built by hand, so
/// this is mechanical evidence; the measurement on a real kext is in
/// `docs/validation/loader-coverage-2026-12-15.md`.
fn handmade_image(filetype: u32) -> Vec<u8> {
    fn u32le(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn u64le(v: &mut Vec<u8>, x: u64) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn name16(v: &mut Vec<u8>, s: &str) {
        let mut b = [0u8; 16];
        b[..s.len()].copy_from_slice(s.as_bytes());
        v.extend_from_slice(&b);
    }
    const SYMOFF: u32 = 0x140;
    const STROFF: u32 = 0x180;
    const RELOFF: u32 = 0x1c0;
    let mut v = Vec::new();
    // mach_header_64
    for x in [
        0xfeed_facf,
        0x0100_0007,
        3,
        filetype,
        3,
        152 + 24 + 80,
        0,
        0,
    ] {
        u32le(&mut v, x);
    }
    // LC_SEGMENT_64 with one section
    u32le(&mut v, 0x19);
    u32le(&mut v, 72 + 80);
    name16(&mut v, "__DATA");
    for x in [0x1000u64, 0x1000, 0, 0x400] {
        u64le(&mut v, x);
    }
    for x in [3, 3, 1, 0] {
        u32le(&mut v, x);
    }
    name16(&mut v, "__got");
    name16(&mut v, "__DATA");
    u64le(&mut v, 0x1000);
    u64le(&mut v, 16);
    for x in [0x300, 3, 0, 0, 6, 0, 0, 0] {
        u32le(&mut v, x);
    }
    // LC_SYMTAB
    for x in [2, 24, SYMOFF, 2, STROFF, 16] {
        u32le(&mut v, x);
    }
    // LC_DYSYMTAB: iundefsym 0, nundefsym 2, extreloff/nextrel
    u32le(&mut v, 0xb);
    u32le(&mut v, 80);
    for x in [0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, RELOFF, 3, 0, 0] {
        u32le(&mut v, x);
    }
    v.resize(0x400, 0);
    // two undefined externals: `_alpha`, `_beta`
    for (i, strx) in [1u32, 8].into_iter().enumerate() {
        let at = SYMOFF as usize + i * 16;
        v[at..at + 4].copy_from_slice(&strx.to_le_bytes());
        v[at + 4] = 0x01; // N_UNDF | N_EXT
    }
    v[STROFF as usize..STROFF as usize + 14].copy_from_slice(b"\0_alpha\0_beta\0");
    // r_address, r_info = symbolnum | length 3 << 25 | extern << 27
    let entries = [(0u32, 0u32, 1u32), (8, 1, 1), (4, 0, 0)];
    for (i, (addr, sym, ext)) in entries.into_iter().enumerate() {
        let at = RELOFF as usize + i * 8;
        v[at..at + 4].copy_from_slice(&addr.to_le_bytes());
        let info = sym | (3 << 25) | (ext << 27);
        v[at + 4..at + 8].copy_from_slice(&info.to_le_bytes());
    }
    v
}

#[test]
fn a_kext_names_the_slots_its_external_relocations_bind() {
    let img = handmade_image(0xb);
    let binary = LoadedBinary::from_bytes(img, "k.kext".into()).expect("load");
    let mut got: Vec<_> = binary
        .relocation_symbols
        .iter()
        .map(|(a, n)| (*a, n.clone()))
        .collect();
    got.sort();
    // Offsets count from the first segment (0x1000); the local entry names nothing.
    assert_eq!(
        got,
        vec![(0x1000, "alpha".to_string()), (0x1008, "beta".to_string())]
    );
}

#[test]
fn a_file_type_other_than_kext_is_left_alone() {
    // MH_BUNDLE: the relocation base rule was not measured for it.
    let binary = LoadedBinary::from_bytes(handmade_image(0x8), "b.bundle".into()).expect("load");
    assert!(binary.relocation_symbols.is_empty());
}
