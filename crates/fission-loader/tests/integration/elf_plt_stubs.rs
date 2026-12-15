//! A call through the `.plt` of an AArch64, ARM or RISC-V image lands on an
//! entry the loader names, as it already did on x86.
//!
//! `tests/fixtures/plt/*.so` are real clang/lld images. The GOT slot of each
//! entry is the `JUMP_SLOT` offset `readelf -r` prints; the entry addresses
//! are the `.plt` addresses `llvm-objdump -d` shows for the instructions that
//! compute that slot (worked out by hand in the comments).

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn load(name: &str) -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plt")
        .join(name);
    LoadedBinary::from_file(&path).expect("load fixture")
}

struct Expected {
    file: &'static str,
    /// `(entry address, size, GOT slot)` of the entry for `self_plt_callee`
    /// and for `external_helper`.
    callee: (u64, u64, u64),
    helper: (u64, u64, u64),
    /// Where the object defines `self_plt_callee` (`readelf -r` symbol value).
    definition: u64,
}

const IMAGES: &[Expected] = &[
    // adrp page 0x30000 + 0x4d8 / + 0x4e0.
    Expected {
        file: "plt_aarch64.so",
        callee: (0x10400, 16, 0x304d8),
        helper: (0x10410, 16, 0x304e0),
        definition: 0x1039c,
    },
    // Entries 24 bytes apart (padded with nops); page 0x30000 + 0x588 / + 0x590.
    Expected {
        file: "plt_aarch64_bti.so",
        callee: (0x10490, 16, 0x30588),
        helper: (0x104a8, 16, 0x30590),
        definition: 0x1042c,
    },
    // i386 PIC: `jmp *disp(%ebx)`, `%ebx` = .got.plt (0x3350): + 0xc / + 0x10.
    Expected {
        file: "plt_i386.so",
        callee: (0x12e0, 16, 0x335c),
        helper: (0x12f0, 16, 0x3360),
        definition: 0x1280,
    },
    // pc (entry + 8) + 0x20000 + 0x74: 0x10268 + 0x20000 + 0x74 = 0x302dc.
    Expected {
        file: "plt_armv7.so",
        callee: (0x10260, 12, 0x302dc),
        helper: (0x10270, 12, 0x302e0),
        definition: 0x10210,
    },
    // auipc: 0x1410 + 0x2000 + 0xd0 = 0x34e0.
    Expected {
        file: "plt_riscv64.so",
        callee: (0x1410, 16, 0x34e0),
        helper: (0x1420, 16, 0x34e8),
        definition: 0x13c4,
    },
];

fn plt_entries(binary: &LoadedBinary) -> Vec<(String, u64, u64, bool, Option<String>)> {
    let mut entries: Vec<_> = binary
        .functions
        .iter()
        .filter(|f| f.origin.as_deref() == Some("elf-plt-stub"))
        .map(|f| {
            (
                f.name.clone(),
                f.address,
                f.size,
                f.is_import,
                f.kind.clone(),
            )
        })
        .collect();
    entries.sort_by_key(|e| e.1);
    entries
        .into_iter()
        .map(|(name, address, size, import, kind)| (name, address, size, import, kind))
        .collect()
}

#[test]
fn every_plt_entry_of_a_non_x86_image_is_named_at_its_address() {
    for image in IMAGES {
        let binary = load(image.file);
        let entries = plt_entries(&binary);
        let find = |name: &str| {
            entries
                .iter()
                .find(|e| e.0 == name)
                .unwrap_or_else(|| panic!("{}: no PLT entry for {name}: {entries:?}", image.file))
        };
        assert_eq!(entries.len(), 2, "{}: {entries:?}", image.file);
        assert_eq!(find("self_plt_callee").1, image.callee.0, "{}", image.file);
        assert_eq!(find("self_plt_callee").2, image.callee.1, "{}", image.file);
        assert_eq!(find("external_helper").1, image.helper.0, "{}", image.file);
        assert_eq!(find("external_helper").2, image.helper.1, "{}", image.file);
        // The entry reads the slot `readelf -r` lists for that symbol.
        for (name, slot) in [
            ("self_plt_callee", image.callee.2),
            ("external_helper", image.helper.2),
        ] {
            assert_eq!(
                binary.iat_symbols.get(&slot).map(String::as_str),
                Some(name),
                "{}: slot {slot:#x}",
                image.file
            );
        }
    }
}

#[test]
fn a_plt_entry_for_a_symbol_the_object_defines_is_a_thunk_to_it() {
    for image in IMAGES {
        let binary = load(image.file);
        let function = |name: &str| {
            binary
                .functions
                .iter()
                .find(|f| f.origin.as_deref() == Some("elf-plt-stub") && f.name == name)
                .unwrap_or_else(|| panic!("{}: {name}", image.file))
        };
        let own = function("self_plt_callee");
        assert!(!own.is_import, "{}", image.file);
        assert_eq!(own.kind.as_deref(), Some("plt_thunk"), "{}", image.file);
        assert_eq!(own.thunk_target, Some(image.definition), "{}", image.file);
        let external = function("external_helper");
        assert!(external.is_import, "{}", image.file);
        assert_eq!(
            external.kind.as_deref(),
            Some("import_thunk"),
            "{}",
            image.file
        );
    }
}

#[test]
fn the_resolver_stub_at_the_head_of_the_plt_is_not_an_entry() {
    for image in IMAGES {
        let binary = load(image.file);
        let first = image.callee.0.min(image.helper.0);
        assert!(
            plt_entries(&binary).iter().all(|e| e.1 >= first),
            "{}",
            image.file
        );
    }
}
