//! A packer, protector, SFX or installer claim is a claim about how a file is
//! laid out: a stub at the entry point, a packer's own sections, a payload in
//! the overlay. A file that only *names* packers -- a tool that detects,
//! documents or builds them carries every name as data -- is not packed, and
//! `detect` must not say it is at the confidence that drives the CLI's
//! "appears packed/protected" warning (Medium and up).
//!
//! The negative fixture is a hand-assembled PE32+ whose `.rdata` holds the
//! packer and protector names below, plus the loader-stub imports
//! (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`, ...) that nearly every
//! PE imports anyway. Its code is `xor eax, eax; ret` and it has no overlay.
//! The positive control is the real UPX fixtures of `upx_unpack.rs`, which
//! must still be called UPX at Medium or above, and listed once.

use fission_loader::loader::packers::{PackingVerdict, detect_packing};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_loader::{Confidence, Detection, DetectionType, LoadedBinary, detect};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

const MACHINE_AMD64: u16 = 0x8664;
const TEXT_RAW: usize = 0x200;
const TEXT_RVA: u32 = 0x1000;
const RDATA_RAW: usize = 0x400;
const RDATA_RVA: u32 = 0x2000;
/// Where the packer names start inside `.rdata`, after the import table.
const NAMES_RVA: u32 = 0x2400;

/// The import set of a loader stub, which ordinary programs import too.
const STUB_IMPORTS: &[&str] = &[
    "LoadLibraryA",
    "GetProcAddress",
    "VirtualProtect",
    "VirtualAlloc",
    "VirtualFree",
    "ExitProcess",
];

/// Strings the built-in string detector treats as packer names.
const STRING_DETECTOR_NAMES: &[&str] = &[
    "PYZ-00",
    "_MEIPASS",
    "PyInstaller",
    "pyi-runtime",
    "PYTHONHOME",
    "py2exe",
    "PYTHONSCRIPT",
    "cx_Freeze",
];

fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    put(data, at, &value.to_le_bytes());
}

fn put_u32(data: &mut [u8], at: usize, value: u32) {
    put(data, at, &value.to_le_bytes());
}

fn put_u64(data: &mut [u8], at: usize, value: u64) {
    put(data, at, &value.to_le_bytes());
}

fn rdata(rva: u32) -> usize {
    RDATA_RAW + (rva - RDATA_RVA) as usize
}

fn align(value: usize, to: usize) -> usize {
    value.div_ceil(to) * to
}

/// Names of packers and protectors, as a detector or its documentation holds
/// them, plus the ones the built-in string detector looks for.
fn wrapper_literals() -> BTreeSet<String> {
    [
        "UPX!",
        "UPX0",
        "Themida",
        "VMProtect",
        "ASPack",
        "Enigma protector",
        "PECompact2",
        "MPRESS1",
        "NullsoftInst",
        "Inno Setup",
    ]
    .iter()
    .chain(STRING_DETECTOR_NAMES)
    .map(|s| (*s).to_string())
    .collect()
}

/// A PE32+ console program whose code returns 0 and whose `.rdata` holds an
/// import table for `STUB_IMPORTS` from KERNEL32.dll and then `names`.
fn pe64_naming(names: &BTreeSet<String>) -> Vec<u8> {
    let names_len: usize = names.iter().map(|n| n.len() + 1).sum();
    let rdata_size = align((NAMES_RVA - RDATA_RVA) as usize + names_len, 0x200);
    let mut data = vec![0u8; RDATA_RAW + rdata_size];

    put(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3c, 0x80);
    put(&mut data, 0x80, b"PE\0\0");
    let file_header = 0x84;
    put_u16(&mut data, file_header, MACHINE_AMD64);
    put_u16(&mut data, file_header + 2, 2); // .text, .rdata
    put_u16(&mut data, file_header + 16, 240); // optional header size
    put_u16(&mut data, file_header + 18, 0x0022); // executable, large-address aware
    let optional = file_header + 20;
    put_u16(&mut data, optional, 0x20b);
    put_u32(&mut data, optional + 16, TEXT_RVA); // entry point
    put_u64(&mut data, optional + 24, 0x1_4000_0000); // image base
    put_u32(&mut data, optional + 32, 0x1000); // section alignment
    put_u32(&mut data, optional + 36, 0x200); // file alignment
    put_u16(&mut data, optional + 40, 6); // OS version
    put_u16(&mut data, optional + 48, 6); // subsystem version
    let size_of_image = RDATA_RVA as usize + align(rdata_size, 0x1000);
    put_u32(&mut data, optional + 56, size_of_image as u32);
    put_u32(&mut data, optional + 60, 0x200); // size of headers
    put_u16(&mut data, optional + 68, 3); // console
    put_u32(&mut data, optional + 108, 16); // data directory count
    let directories = optional + 112;
    put_u32(&mut data, directories + 8, RDATA_RVA); // import directory
    put_u32(&mut data, directories + 12, 40);

    let section = optional + 240;
    put(&mut data, section, b".text");
    put_u32(&mut data, section + 8, 0x200);
    put_u32(&mut data, section + 12, TEXT_RVA);
    put_u32(&mut data, section + 16, 0x200);
    put_u32(&mut data, section + 20, TEXT_RAW as u32);
    put_u32(&mut data, section + 36, 0x6000_0020); // code, execute, read
    let section = section + 40;
    put(&mut data, section, b".rdata");
    put_u32(&mut data, section + 8, rdata_size as u32);
    put_u32(&mut data, section + 12, RDATA_RVA);
    put_u32(&mut data, section + 16, rdata_size as u32);
    put_u32(&mut data, section + 20, RDATA_RAW as u32);
    put_u32(&mut data, section + 36, 0x4000_0040); // initialized data, read

    put(&mut data, TEXT_RAW, &[0x31, 0xc0, 0xc3]); // xor eax, eax; ret

    let (ilt, iat, dll_name, hint_names) = (0x2080, 0x20c0, 0x2040, 0x2100);
    let descriptor = rdata(RDATA_RVA);
    put_u32(&mut data, descriptor, ilt); // OriginalFirstThunk
    put_u32(&mut data, descriptor + 12, dll_name);
    put_u32(&mut data, descriptor + 16, iat); // FirstThunk
    put(&mut data, rdata(dll_name), b"KERNEL32.dll");
    for (index, name) in STUB_IMPORTS.iter().enumerate() {
        let entry = hint_names + index as u32 * 0x20;
        put(&mut data, rdata(entry) + 2, name.as_bytes());
        put_u64(&mut data, rdata(ilt) + index * 8, u64::from(entry));
        put_u64(&mut data, rdata(iat) + index * 8, u64::from(entry));
    }

    let mut at = rdata(NAMES_RVA);
    for name in names {
        put(&mut data, at, name.as_bytes());
        at += name.len() + 1;
    }
    data
}

fn wrappers_at_or_above(detections: &[Detection], floor: Confidence) -> Vec<String> {
    detections
        .iter()
        .filter(|d| d.detection_type.is_wrapper() && d.confidence >= floor)
        .map(|d| {
            format!(
                "{} [{}] {}",
                d.display(),
                d.detection_type,
                d.details.clone().unwrap_or_default()
            )
        })
        .collect()
}

#[test]
fn packer_names_as_data_are_not_evidence_of_packing() {
    let names = wrapper_literals();
    let bytes = pe64_naming(&names);
    let binary = LoadedBinary::from_bytes(bytes, "names.exe".to_string())
        .expect("the hand-built PE32+ loads");
    assert!(
        STUB_IMPORTS
            .iter()
            .all(|f| binary.iat_symbols.values().any(|v| v.contains(f))),
        "the fixture's stub imports must be parsed: {:?}",
        binary.iat_symbols
    );
    assert_eq!(
        detect_packing(&binary).verdict,
        PackingVerdict::NotPacked,
        "the loader's structural verdict on the fixture"
    );

    let detections = detect(&binary).detections;
    // Not vacuous: the string detector sees the names and lists a claim...
    assert!(
        detections.iter().any(|d| d.detection_type.is_wrapper()),
        "a weak wrapper claim must still be listed: {detections:#?}"
    );
    // ...but none reaches the confidence the packed warning acts on.
    let claims = wrappers_at_or_above(&detections, Confidence::Medium);
    assert!(
        claims.is_empty(),
        "names in .rdata were taken as packing evidence:\n{}",
        claims.join("\n")
    );
}

fn upx_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/upx")
        .join(name)
}

#[test]
fn upx_packed_fixtures_are_still_detected_as_packed() {
    let mut checked = 0;
    for original in ["pe32.exe", "pe64.exe", "elf32_static", "elf64_static"] {
        for method in ["nrv2b", "nrv2d", "nrv2e", "lzma"] {
            let name = match original.strip_suffix(".exe") {
                Some(stem) => format!("{stem}.{method}.upx.exe"),
                None => format!("{original}.{method}.upx"),
            };
            let binary = LoadedBinary::from_file(upx_fixture(&name)).unwrap();
            let detections = detect(&binary).detections;
            let upx: Vec<&Detection> = detections.iter().filter(|d| d.name == "UPX").collect();
            assert!(
                matches!(
                    upx.as_slice(),
                    [d] if d.detection_type == DetectionType::Packer
                        && d.confidence >= Confidence::Medium
                ),
                "{name}: UPX listed once at Medium+ expected, got {detections:#?}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 16);
}

/// The packing analysis matches a section name with or without its leading dot,
/// the section rules only `.vmp*`. Either way `detect` lists the protector once.
#[test]
fn a_suspected_protector_is_listed_once() {
    for (section, confidence) in [("vmp0", Confidence::Medium), (".vmp0", Confidence::High)] {
        let mut binary =
            LoadedBinaryBuilder::new("t".to_string(), DataBuffer::Heap(vec![0; 0x200]))
                .format("PE32")
                .entry_point(0x1000)
                .add_section(SectionInfo {
                    name: section.to_string(),
                    virtual_address: 0x1000,
                    virtual_size: 0x200,
                    file_offset: 0,
                    file_size: 0x200,
                    is_executable: true,
                    is_readable: true,
                    is_writable: true,
                })
                .build()
                .unwrap();
        let report = detect_packing(&binary);
        assert_eq!(report.verdict, PackingVerdict::Suspected, "{section}");
        binary.packing = Some(Arc::new(report));

        let detections = detect(&binary).detections;
        assert!(
            matches!(
                detections.as_slice(),
                [d] if d.detection_type == DetectionType::Protector
                    && d.name == "VMProtect"
                    && d.confidence == confidence
            ),
            "{section}: {detections:#?}"
        );
    }
}

#[test]
fn upx_originals_are_not_called_packed() {
    for original in ["pe32.exe", "pe64.exe", "elf32_static", "elf64_static"] {
        let binary = LoadedBinary::from_file(upx_fixture(original)).unwrap();
        let claims = wrappers_at_or_above(&detect(&binary).detections, Confidence::Medium);
        assert!(claims.is_empty(), "{original}: {}", claims.join("\n"));
    }
}
