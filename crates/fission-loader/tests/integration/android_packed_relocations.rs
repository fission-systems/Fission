//! Android-packed (`APS2`) and RELR relocation sections are read like
//! ordinary `RELA`: the `RELATIVE` sites, the `GLOB_DAT` slot that names a
//! symbol, and the `JUMP_SLOT` that names an import.
//!
//! `tests/fixtures/android/*.so` are real clang/lld images (see its README);
//! each table is `llvm-readelf --relocs`, whose offsets are the oracle.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn load(name: &str) -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/android")
        .join(name);
    LoadedBinary::from_file(&path).expect("load fixture")
}

struct Expected {
    file: &'static str,
    relative: u32,
    glob_dat: u32,
    jump_slot: u32,
    /// `(site, addend)` of every `RELATIVE` relocation.
    relative_sites: &'static [(u64, i64)],
    /// `(slot, symbol)` of the `GLOB_DAT` and `JUMP_SLOT` relocations.
    slots: &'static [(u64, &'static str)],
}

const IMAGES: &[Expected] = &[
    Expected {
        file: "aarch64_packed_android.so",
        relative: 1027,
        glob_dat: 1025,
        jump_slot: 1026,
        // RELA flavor: the addends are in the stream.
        relative_sites: &[
            (0xc648, 0x44b4),
            (0xc650, 0x44bc),
            (0xc658, 0x44c4),
            (0xc660, 0x44cc),
            (0xc668, 0x3d0),
            (0xc670, 0x3da),
            (0xc678, 0x3d4),
        ],
        slots: &[(0x8620, "table"), (0x8640, "ext_helper")],
    },
    Expected {
        file: "aarch64_relr.so",
        relative: 1027,
        glob_dat: 1025,
        jump_slot: 1026,
        // RELR: the addend is the pointer stored in the image.
        relative_sites: &[
            (0xc668, 0x44ac),
            (0xc670, 0x44b4),
            (0xc678, 0x44bc),
            (0xc680, 0x44c4),
            (0xc688, 0x3c8),
            (0xc690, 0x3d2),
            (0xc698, 0x3cc),
        ],
        slots: &[(0x8640, "table"), (0x8660, "ext_helper")],
    },
    Expected {
        file: "armv7_packed_android.so",
        relative: 23,
        glob_dat: 21,
        jump_slot: 22,
        // REL flavor: no addend in the stream, as for an ordinary REL.
        relative_sites: &[
            (0xc3cc, 0),
            (0xc3d0, 0),
            (0xc3d4, 0),
            (0xc3d8, 0),
            (0xc3dc, 0),
            (0xc3e0, 0),
            (0xc3e4, 0),
        ],
        slots: &[(0x83b8, "table"), (0x83c8, "ext_helper")],
    },
    Expected {
        file: "armv7_relr.so",
        relative: 23,
        glob_dat: 21,
        jump_slot: 22,
        relative_sites: &[
            (0xc3d4, 0x42b8),
            (0xc3d8, 0x42c0),
            (0xc3dc, 0x42c8),
            (0xc3e0, 0x42d0),
            (0xc3e4, 0x2a8),
            (0xc3e8, 0x2b2),
            (0xc3ec, 0x2ac),
        ],
        slots: &[(0x83c0, "table"), (0x83d0, "ext_helper")],
    },
];

#[test]
fn packed_relative_relocations_are_read_at_the_sites_readelf_lists() {
    for image in IMAGES {
        let binary = load(image.file);
        let mut relative: Vec<(u64, i64)> = binary
            .relocations
            .iter()
            .filter(|r| r.r_type == image.relative)
            .map(|r| (r.address, r.addend))
            .collect();
        relative.sort_unstable();
        assert_eq!(relative, image.relative_sites, "{}", image.file);
    }
}

#[test]
fn a_symbol_slot_inside_a_packed_section_still_names_its_import() {
    for image in IMAGES {
        let binary = load(image.file);
        for &(slot, name) in image.slots {
            let relocation = binary
                .relocations
                .iter()
                .find(|r| r.address == slot)
                .unwrap_or_else(|| panic!("{}: relocation at {slot:#x}", image.file));
            assert!(
                relocation.r_type == image.glob_dat || relocation.r_type == image.jump_slot,
                "{}: {slot:#x}: {}",
                image.file,
                relocation.r_type
            );
            assert_eq!(
                relocation.symbol_name.as_deref(),
                Some(name),
                "{}",
                image.file
            );
            assert_eq!(
                binary.iat_symbols.get(&slot).map(String::as_str),
                Some(name),
                "{}: iat slot {slot:#x}",
                image.file
            );
        }
    }
}

#[test]
fn no_packed_image_reports_more_relocations_than_readelf_lists() {
    for image in IMAGES {
        let binary = load(image.file);
        assert_eq!(
            binary.relocations.len(),
            image.relative_sites.len() + image.slots.len(),
            "{}",
            image.file
        );
    }
}

/// An `APS2` count larger than its stream must stop at the data, not loop or
/// allocate.
#[test]
fn a_packed_section_claiming_more_than_it_holds_is_cut_off_at_the_data() {
    let mut bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/android")
            .join("aarch64_packed_android.so"),
    )
    .expect("read fixture");
    // The packed section starts with `APS2`; claim 2^40 relocations.
    let at = bytes
        .windows(4)
        .position(|w| w == b"APS2")
        .expect("APS2 stream");
    // SLEB128 of 1 << 40, padded to a fixed 6 bytes by continuation bits.
    let huge = [0x80, 0x80, 0x80, 0x80, 0x80, 0x20];
    bytes[at + 4..at + 10].copy_from_slice(&huge);
    // May load with fewer relocations or be refused; it must return promptly.
    if let Ok(binary) = LoadedBinary::from_bytes(bytes, "bad.so".into()) {
        assert!(binary.relocations.len() < 100);
    }
}
