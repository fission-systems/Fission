//! Emulated unpacking: the stub runs in the emulator (never on the host)
//! until it is about to execute code it wrote into its image.
//!
//! The UPX fixtures are built from a repository-owned source by
//! `fission-loader/tests/fixtures/upx/build.sh`; the static unpacker is the
//! reference the emulated dump must agree with on code bytes and entry. The
//! two small ELFs under `testdata/` are built from `testdata/src/unpack_*.S`.

use std::path::PathBuf;
use std::time::Duration;

use fission_emulator::unpack::{Budget, EmulatedUnpackError, UnpackBudget, emulate_unpack};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::{
    DerivedImage, ImportSymbol, ProcessDump, derived_image_from_dump, unpack_static,
};

const METHODS: [&str; 4] = ["nrv2b", "nrv2d", "nrv2e", "lzma"];

fn upx_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/tests/fixtures/upx")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn testdata(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn emulate(
    name: &str,
    bytes: &[u8],
    budget: &UnpackBudget,
) -> Result<ProcessDump, EmulatedUnpackError> {
    let binary = LoadedBinary::from_bytes(bytes.to_vec(), name.to_string()).expect("load");
    emulate_unpack(binary, budget).map(|r| r.dump)
}

fn rd16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn rd32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn rd64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// `(entry, [(vaddr, file bytes, executable)])` of an ELF's `PT_LOAD`s.
fn elf_loads(b: &[u8]) -> (u64, Vec<(u64, Vec<u8>, bool)>) {
    let is_64 = b[4] == 2;
    let (entry, phoff, phnum, size) = if is_64 {
        (rd64(b, 24), rd64(b, 32) as usize, rd16(b, 56) as usize, 56)
    } else {
        (
            u64::from(rd32(b, 24)),
            rd32(b, 28) as usize,
            rd16(b, 44) as usize,
            32,
        )
    };
    let mut loads = Vec::new();
    for k in 0..phnum {
        let at = phoff + k * size;
        if rd32(b, at) != 1 {
            continue;
        }
        let (flags, off, vaddr, filesz) = if is_64 {
            (
                rd32(b, at + 4),
                rd64(b, at + 8) as usize,
                rd64(b, at + 16),
                rd64(b, at + 32) as usize,
            )
        } else {
            (
                rd32(b, at + 24),
                rd32(b, at + 4) as usize,
                u64::from(rd32(b, at + 8)),
                rd32(b, at + 16) as usize,
            )
        };
        loads.push((vaddr, b[off..off + filesz].to_vec(), flags & 1 != 0));
    }
    (entry, loads)
}

#[test]
fn elf_emulated_dump_matches_the_static_unpack() {
    for original in ["elf64_static", "elf32_static"] {
        for method in METHODS {
            let name = format!("{original}.{method}.upx");
            let packed = upx_fixture(&name);
            let reference = unpack_static(&packed).unwrap().expect("UPX header");
            let dump = emulate(&name, &packed, &UnpackBudget::default())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let derived = derived_image_from_dump(&packed, &dump).expect("rebuild");

            let (want_entry, want) = elf_loads(&reference.bytes);
            let (got_entry, got) = elf_loads(&derived.bytes);
            assert_eq!(got_entry, want_entry, "{name}: entry");
            assert_eq!(dump.evidence.oep, want_entry, "{name}: OEP");
            let code: Vec<_> = want.iter().filter(|l| l.2).collect();
            assert!(!code.is_empty(), "{name}: no code segment");
            for (vaddr, bytes, _) in code {
                let found = got
                    .iter()
                    .find(|l| l.0 == *vaddr)
                    .unwrap_or_else(|| panic!("{name}: no PT_LOAD at {vaddr:#x}"));
                assert!(found.1 == *bytes, "{name}: code at {vaddr:#x} differs");
            }
            // With the original header back in memory, every segment is
            // restored: the file is the original up to its section headers.
            assert_eq!(got.len(), want.len(), "{name}: segment count");
            for ((gv, gb, _), (wv, wb, _)) in got.iter().zip(&want) {
                assert_eq!(gv, wv, "{name}");
                assert!(gb == wb, "{name}: segment {wv:#x} differs");
            }
            assert_eq!(derived.provenance.packer, "emulated");
            let evidence = derived.provenance.emulation.as_ref().expect("evidence");
            assert_eq!(evidence.oep, want_entry);
            assert!(evidence.instructions > 0);
        }
    }
}

/// `(entry RVA, [(name, RVA, bytes)])` of a PE's sections, bytes as stored.
fn pe_sections(b: &[u8]) -> (u32, Vec<(String, u32, Vec<u8>)>) {
    let pe = rd32(b, 0x3c) as usize;
    let n = rd16(b, pe + 6) as usize;
    let opt = pe + 24;
    let table = opt + rd16(b, pe + 20) as usize;
    let entry = rd32(b, opt + 16);
    let sections = (0..n)
        .map(|k| {
            let at = table + k * 40;
            let name = String::from_utf8_lossy(&b[at..at + 8])
                .trim_end_matches('\0')
                .to_string();
            let vsize = rd32(b, at + 8) as usize;
            let va = rd32(b, at + 12);
            let raw = rd32(b, at + 16) as usize;
            let ptr = rd32(b, at + 20) as usize;
            // The stored bytes, without the file-alignment padding past the
            // section's size in memory.
            let len = raw.min(vsize);
            (name, va, b[ptr..(ptr + len).min(b.len())].to_vec())
        })
        .collect();
    (entry, sections)
}

/// `len` bytes at `rva` of a PE file, through its section table.
fn pe_rva(b: &[u8], rva: u32, len: usize) -> Vec<u8> {
    let (_, sections) = pe_sections(b);
    let (_, va, bytes) = sections
        .iter()
        .find(|(_, va, bytes)| rva >= *va && (rva - va) as usize + len <= bytes.len())
        .unwrap_or_else(|| panic!("no section holds {len} bytes at RVA {rva:#x}"));
    bytes[(rva - va) as usize..(rva - va) as usize + len].to_vec()
}

fn iat_names(bytes: &[u8]) -> Vec<(u64, String)> {
    let binary = LoadedBinary::from_bytes(bytes.to_vec(), "pe".to_string()).expect("load");
    let mut names: Vec<(u64, String)> = binary
        .inner()
        .iat_symbols
        .iter()
        .map(|(&a, n)| (a, n.to_ascii_lowercase()))
        .collect();
    names.sort();
    names
}

#[test]
fn pe_emulated_dump_matches_the_static_unpack() {
    for original in ["pe32", "pe64"] {
        for method in METHODS {
            let name = format!("{original}.{method}.upx.exe");
            let packed = upx_fixture(&name);
            let reference: DerivedImage = unpack_static(&packed).unwrap().expect("UPX header");
            let dump = emulate(&name, &packed, &UnpackBudget::default())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let derived = derived_image_from_dump(&packed, &dump).expect("rebuild");

            let (want_entry, want) = pe_sections(&reference.bytes);
            let (got_entry, _) = pe_sections(&derived.bytes);
            assert_eq!(got_entry, want_entry, "{name}: entry RVA");
            let (_, text_va, text) = want
                .iter()
                .find(|s| s.0 == ".text")
                .expect("reference has .text");
            assert!(
                pe_rva(&derived.bytes, *text_va, text.len()) == *text,
                "{name}: .text differs"
            );

            // Every import the original program calls through is named at
            // the same IAT slot.
            let want_iat = iat_names(&reference.bytes);
            let got_iat = iat_names(&derived.bytes);
            for slot in &want_iat {
                assert!(got_iat.contains(slot), "{name}: missing import {slot:?}");
            }
            assert!(
                dump.imports
                    .iter()
                    .all(|i| matches!(i.symbol, ImportSymbol::Name(_) | ImportSymbol::Ordinal(_))),
            );
        }
    }
}

#[test]
fn intermediate_layers_are_counted_and_the_run_stops_before_the_payload() {
    let bytes = testdata("unpack_two_layers.elf");
    let dump = emulate("two_layers", &bytes, &UnpackBudget::default()).expect("unpack");
    // `.payload` is the zero-initialised RWX section stage 2 fills.
    assert_eq!(dump.evidence.oep, 0x100_3000);
    assert_eq!(dump.evidence.oep_page, 0x100_3000);
    assert_eq!(dump.evidence.layers, 1, "stage 2 ran outside the image");
    assert_eq!(dump.evidence.layer_entries.len(), 1);
    assert!(
        !(0x100_0000..0x100_4000).contains(&dump.evidence.layer_entries[0]),
        "the layer is the anonymous mapping, not the image"
    );
    // Stopped *before* the payload ran: its exit(42) never happened, and the
    // dump holds the payload bytes stage 2 copied in.
    let payload = dump
        .regions
        .iter()
        .find(|r| r.start <= 0x100_3000 && r.end() > 0x100_3000)
        .expect("payload region dumped");
    let at = (0x100_3000 - payload.start) as usize;
    assert_eq!(&payload.bytes[at..at + 5], &[0xb8, 60, 0, 0, 0]);
    let image = derived_image_from_dump(&bytes, &dump).expect("rebuild");
    let (entry, _) = elf_loads(&image.bytes);
    assert_eq!(entry, 0x100_3000);
}

fn budget_error(fixture: &str, budget: UnpackBudget) -> Budget {
    let bytes = testdata(fixture);
    match emulate(fixture, &bytes, &budget) {
        Err(EmulatedUnpackError::BudgetExhausted { budget, .. }) => budget,
        other => panic!("{fixture}: expected BudgetExhausted, got {other:?}"),
    }
}

#[test]
fn a_stub_that_never_transfers_ends_in_budget_exhausted() {
    let small = UnpackBudget {
        max_instructions: 200_000,
        ..UnpackBudget::default()
    };
    assert_eq!(
        budget_error("unpack_never_transfers.elf", small),
        Budget::Instructions
    );
    let no_time = UnpackBudget {
        wall_clock: Duration::ZERO,
        ..UnpackBudget::default()
    };
    assert_eq!(
        budget_error("unpack_never_transfers.elf", no_time),
        Budget::WallClock
    );
    let no_memory = UnpackBudget {
        max_guest_bytes: 1,
        ..UnpackBudget::default()
    };
    assert_eq!(
        budget_error("unpack_never_transfers.elf", no_memory),
        Budget::GuestMemory
    );
}

#[test]
fn layer_and_dump_caps_end_in_budget_exhausted() {
    let no_layers = UnpackBudget {
        max_layers: 0,
        ..UnpackBudget::default()
    };
    assert_eq!(
        budget_error("unpack_two_layers.elf", no_layers),
        Budget::Layers
    );
    let tiny_dump = UnpackBudget {
        max_dump_bytes: 1,
        ..UnpackBudget::default()
    };
    assert_eq!(
        budget_error("unpack_two_layers.elf", tiny_dump),
        Budget::DumpSize
    );
}
