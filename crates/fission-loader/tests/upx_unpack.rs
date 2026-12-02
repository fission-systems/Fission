//! UPX detection and static unpacking against fixtures built from
//! `tests/fixtures/upx/upx_sample.c` by `tests/fixtures/upx/build.sh`.
//! Nothing here executes a fixture; they are only read and parsed.

use std::path::PathBuf;

use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::{
    PackingSignalKind, PackingVerdict, UnpackSupport, detect_packing, unpack_static,
};

const METHODS: &[&str] = &["nrv2b", "nrv2d", "nrv2e", "lzma"];

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/upx")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn packed_name(original: &str, method: &str) -> String {
    match original.strip_suffix(".exe") {
        Some(stem) => format!("{stem}.{method}.upx.exe"),
        None => format!("{original}.{method}.upx"),
    }
}

#[test]
fn elf_unpacks_byte_identical_for_every_method() {
    for original in ["elf64_static", "elf32_static"] {
        let want = read(original);
        for method in METHODS {
            let name = packed_name(original, method);
            let packed = read(&name);
            let derived = unpack_static(&packed)
                .unwrap_or_else(|e| panic!("{name}: {e}"))
                .unwrap_or_else(|| panic!("{name}: no UPX header found"));
            assert_eq!(derived.provenance.method, *method, "{name}");
            assert_eq!(derived.bytes.len(), want.len(), "{name}: size");
            assert!(derived.bytes == want, "{name}: bytes differ from original");
        }
    }
}

#[test]
fn unpacking_never_touches_the_input_file() {
    let path = fixture("elf64_static.nrv2e.upx");
    let before = std::fs::read(&path).unwrap();
    let _ = unpack_static(&before).unwrap();
    let _ = LoadedBinary::from_file(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn plain_binary_has_nothing_to_unpack() {
    for original in ["elf64_static", "elf32_static", "pe32.exe", "pe64.exe"] {
        assert!(
            unpack_static(&read(original)).unwrap().is_none(),
            "{original}"
        );
    }
}

#[test]
fn packed_fixtures_are_detected_as_upx_with_static_support() {
    for original in ["elf64_static", "elf32_static", "pe32.exe", "pe64.exe"] {
        for method in METHODS {
            let name = packed_name(original, method);
            let binary = LoadedBinary::from_file(fixture(&name)).unwrap();
            let report = binary
                .packing
                .clone()
                .expect("packing fact recorded on load");
            assert_eq!(report.verdict, PackingVerdict::Packed, "{name}");
            let packer = report.packer.as_ref().expect("packer identity");
            assert_eq!(packer.name, "UPX", "{name}");
            assert_eq!(packer.method.as_deref(), Some(*method), "{name}");
            assert_eq!(packer.unpack_support, UnpackSupport::Static, "{name}");
            assert!(
                report.has_signal(PackingSignalKind::StubSignature),
                "{name}"
            );
            assert_eq!(report, detect_packing(&binary), "{name}: deterministic");
        }
    }
}

#[test]
fn original_fixtures_are_not_packed() {
    for original in ["elf64_static", "elf32_static", "pe32.exe", "pe64.exe"] {
        let binary = LoadedBinary::from_file(fixture(original)).unwrap();
        let report = binary.packing.clone().unwrap();
        assert_eq!(
            report.verdict,
            PackingVerdict::NotPacked,
            "{original}: {report:?}"
        );
        assert!(report.packer.is_none(), "{original}");
    }
}

/// Bytes of a section named `name` in a PE file, by raw pointer/size.
fn pe_section<'a>(file: &'a [u8], name: &str) -> &'a [u8] {
    let lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let nsec = u16::from_le_bytes(file[lfanew + 6..lfanew + 8].try_into().unwrap()) as usize;
    let opt = u16::from_le_bytes(file[lfanew + 20..lfanew + 22].try_into().unwrap()) as usize;
    let table = lfanew + 24 + opt;
    for k in 0..nsec {
        let s = &file[table + 40 * k..table + 40 * (k + 1)];
        let n = std::str::from_utf8(&s[..8]).unwrap().trim_end_matches('\0');
        if n == name {
            let vsize = u32::from_le_bytes(s[8..12].try_into().unwrap()) as usize;
            let size = u32::from_le_bytes(s[16..20].try_into().unwrap()) as usize;
            let ptr = u32::from_le_bytes(s[20..24].try_into().unwrap()) as usize;
            return &file[ptr..ptr + size.min(vsize)];
        }
    }
    panic!("no section {name}");
}

/// `DLL!function` with the DLL part lower-cased: UPX takes the kernel32
/// name from its own stub's import table (`KERNEL32.DLL`), and Windows DLL
/// names are case-insensitive.
fn import_names(binary: &LoadedBinary) -> Vec<String> {
    let mut names: Vec<String> = binary
        .iat_symbols
        .values()
        .map(|n| match n.split_once('!') {
            Some((dll, func)) => format!("{}!{func}", dll.to_ascii_lowercase()),
            None => n.clone(),
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

#[test]
fn pe_unpacks_to_original_code_entry_and_imports() {
    for original in ["pe32.exe", "pe64.exe"] {
        let want = read(original);
        let want_bin = LoadedBinary::from_bytes(want.clone(), original.to_string()).unwrap();
        for method in METHODS {
            let name = packed_name(original, method);
            let derived = unpack_static(&read(&name))
                .unwrap_or_else(|e| panic!("{name}: {e}"))
                .unwrap_or_else(|| panic!("{name}: no UPX header found"));
            // Code is restored exactly: decompression and the call-trick
            // filter are both undone.
            assert!(
                pe_section(&derived.bytes, ".text") == pe_section(&want, ".text"),
                "{name}: .text differs from original"
            );
            let got = LoadedBinary::from_bytes(derived.bytes.clone(), name.clone())
                .unwrap_or_else(|e| panic!("{name}: derived image does not load: {e}"));
            assert_eq!(got.entry_point, want_bin.entry_point, "{name}: entry");
            assert_eq!(got.image_base, want_bin.image_base, "{name}: image base");
            assert_eq!(
                import_names(&got),
                import_names(&want_bin),
                "{name}: imports"
            );
            assert_eq!(
                got.iat_symbols
                    .keys()
                    .collect::<std::collections::BTreeSet<_>>(),
                want_bin
                    .iat_symbols
                    .keys()
                    .collect::<std::collections::BTreeSet<_>>(),
                "{name}: IAT slot addresses"
            );
            // Both fixtures are ASLR-enabled, so UPX kept their base
            // relocations: the rebuilt table must name the same sites, and
            // the values at those sites (pointers in .data/.rdata) must be
            // the original ones again.
            let sites = |b: &LoadedBinary| {
                b.relocations
                    .iter()
                    .filter(|r| r.r_type != 0)
                    .map(|r| (r.address, r.r_type))
                    .collect::<std::collections::BTreeSet<_>>()
            };
            assert!(
                !sites(&want_bin).is_empty(),
                "{original}: fixture has relocations"
            );
            assert_eq!(sites(&got), sites(&want_bin), "{name}: relocation sites");
            assert!(
                pe_section(&derived.bytes, ".data") == pe_section(&want, ".data"),
                "{name}: .data differs from original"
            );
        }
    }
}

/// A real UPX PE (valid header, checksums and Adler-32) whose stored section
/// table puts a section past the decompressed image. Found by review
/// fuzzing; it used to panic in release builds.
#[test]
fn crafted_pe_with_out_of_image_section_is_rejected_not_panicking() {
    let packed = read("pe32_section_va.crafted.upx.exe");
    let err = unpack_static(&packed).expect_err("must not unpack");
    assert!(err.to_string().contains("outside"), "{err}");
    // Loading the packed bytes still works; only the unpack is refused.
    let binary = LoadedBinary::from_bytes(packed, "crafted".into()).unwrap();
    assert_eq!(binary.packing.unwrap().verdict, PackingVerdict::Packed);
}

/// `p_blocksize` and `b_info.sz_unc` are file-controlled. A block claiming
/// far more than the declared original size must be refused before any
/// decompression, not decoded into gigabytes.
#[test]
fn elf_block_larger_than_the_original_is_refused_quickly() {
    let mut packed = read("elf64_static.nrv2b.upx");
    let trailer = packed.len() - 4;
    let overlay = u32::from_le_bytes(packed[trailer..].try_into().unwrap()) as usize;
    // p_info is at overlay_offset; p_blocksize at +8; first b_info at +12.
    packed[overlay + 8..overlay + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    let b_info = overlay + 12;
    packed[b_info..b_info + 4].copy_from_slice(&0x6000_0000u32.to_le_bytes());
    let started = std::time::Instant::now();
    let err = unpack_static(&packed).expect_err("bomb must be refused");
    assert!(err.to_string().contains("unpacked bytes"), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn size_ceiling_scales_with_the_input_within_bounds() {
    use fission_loader::loader::packers::upx::max_unpacked_size;
    assert_eq!(max_unpacked_size(16 * 1024), 64 << 20);
    assert_eq!(max_unpacked_size(2 << 20), 128 << 20);
    assert_eq!(max_unpacked_size(usize::MAX), 1 << 30);
}
