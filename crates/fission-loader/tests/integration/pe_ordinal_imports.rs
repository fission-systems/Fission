//! A PE that imports by ordinal is named from the export table of the DLL it
//! imports from, when that DLL is on the library search path -- and from
//! nothing else. Two tiny PE32 images are assembled by hand: an exporter with
//! named, unnamed and absent ordinals, and an importer that imports them.

use fission_loader::LoadedBinary;
use fission_loader::loader::pipeline::LoadOptions;
use std::path::{Path, PathBuf};

const IMAGE_BASE: u32 = 0x40_0000;
const MACHINE_X86: u16 = 0x14c;
const MACHINE_ARM: u16 = 0x1c0;
/// File offset of the one section, which maps RVA 0x1000.
const RAW: usize = 0x200;

#[derive(Clone, Copy)]
enum Slot {
    /// An address-table entry of zero: the DLL does not export this ordinal.
    Hole,
    /// Exported with no name entry.
    Unnamed,
    Named(&'static str),
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_str(data: &mut [u8], at: usize, text: &str) {
    data[at..at + text.len()].copy_from_slice(text.as_bytes());
}

fn file(rva: u32) -> usize {
    RAW + (rva as usize - 0x1000)
}

/// A PE32 image with a single `.rdata` section at RVA 0x1000 and the given
/// data directories (export, import) as `(rva, size)`.
fn pe32(machine: u16, directories: [(u32, u32); 2]) -> Vec<u8> {
    let mut data = vec![0u8; RAW + 0x600];
    put_str(&mut data, 0, "MZ");
    put_u32(&mut data, 0x3c, 0x80);
    put_str(&mut data, 0x80, "PE\0\0");
    let file_header = 0x84;
    put_u16(&mut data, file_header, machine);
    put_u16(&mut data, file_header + 2, 1); // one section
    put_u16(&mut data, file_header + 16, 224); // optional header size
    put_u16(&mut data, file_header + 18, 0x2102); // executable, 32-bit, DLL-ish
    let optional = file_header + 20;
    put_u16(&mut data, optional, 0x10b);
    put_u32(&mut data, optional + 28, IMAGE_BASE);
    put_u32(&mut data, optional + 32, 0x1000); // section alignment
    put_u32(&mut data, optional + 36, 0x200); // file alignment
    put_u32(&mut data, optional + 56, 0x2000); // size of image
    put_u32(&mut data, optional + 92, 16); // data directory count
    for (index, (rva, size)) in directories.iter().enumerate() {
        put_u32(&mut data, optional + 96 + index * 8, *rva);
        put_u32(&mut data, optional + 96 + index * 8 + 4, *size);
    }
    let section = optional + 224;
    put_str(&mut data, section, ".rdata");
    put_u32(&mut data, section + 8, 0x600); // virtual size
    put_u32(&mut data, section + 12, 0x1000); // virtual address
    put_u32(&mut data, section + 16, 0x600); // raw size
    put_u32(&mut data, section + 20, RAW as u32); // raw offset
    put_u32(&mut data, section + 36, 0x4000_0040); // readable, initialized data
    data
}

/// A DLL exporting `slots` as ordinals `base..`, named as given.
fn exporter(machine: u16, base: u32, slots: &[Slot]) -> Vec<u8> {
    let mut data = pe32(machine, [(0x1000, 0x100), (0, 0)]);
    let dir = file(0x1000);
    let mut named: Vec<(&str, u16)> = slots
        .iter()
        .enumerate()
        .filter_map(|(index, slot)| match slot {
            Slot::Named(name) => Some((*name, index as u16)),
            _ => None,
        })
        .collect();
    // The format keeps the name table sorted.
    named.sort();
    put_u32(&mut data, dir + 12, 0x10e0); // DLL's own name
    put_u32(&mut data, dir + 16, base);
    put_u32(&mut data, dir + 20, slots.len() as u32);
    put_u32(&mut data, dir + 24, named.len() as u32);
    put_u32(&mut data, dir + 28, 0x1040); // address table
    put_u32(&mut data, dir + 32, 0x1080); // name table
    put_u32(&mut data, dir + 36, 0x10c0); // ordinal table
    put_str(&mut data, file(0x10e0), "EXPORTER.DLL");
    for (index, slot) in slots.iter().enumerate() {
        let rva = match slot {
            Slot::Hole => 0,
            _ => 0x1400, // code, outside the export directory: not a forwarder
        };
        put_u32(&mut data, file(0x1040) + index * 4, rva);
    }
    for (index, (name, slot_index)) in named.iter().enumerate() {
        let name_rva = 0x1100 + index as u32 * 0x20;
        put_u32(&mut data, file(0x1080) + index * 4, name_rva);
        put_u16(&mut data, file(0x10c0) + index * 2, *slot_index);
        put_str(&mut data, file(name_rva), name);
    }
    data
}

/// An EXE importing `ordinals` by ordinal from `dll`, then `ByName` by name.
fn importer(machine: u16, dll: &str, ordinals: &[u16]) -> Vec<u8> {
    let mut data = pe32(machine, [(0, 0), (0x1000, 40)]);
    let descriptor = file(0x1000);
    put_u32(&mut data, descriptor, 0x1100); // OriginalFirstThunk
    put_u32(&mut data, descriptor + 12, 0x1040); // Name
    put_u32(&mut data, descriptor + 16, 0x1200); // FirstThunk
    put_str(&mut data, file(0x1040), dll);
    put_str(&mut data, file(0x1082), "ByName"); // hint/name at 0x1080
    for (index, ordinal) in ordinals.iter().enumerate() {
        let thunk = 0x8000_0000 | u32::from(*ordinal);
        put_u32(&mut data, file(0x1100) + index * 4, thunk);
        put_u32(&mut data, file(0x1200) + index * 4, thunk);
    }
    let by_name = ordinals.len() * 4;
    put_u32(&mut data, file(0x1100) + by_name, 0x1080);
    put_u32(&mut data, file(0x1200) + by_name, 0x1080);
    data
}

/// A fresh directory unique to this test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fission-pe-ordinal-{}-{}-{test}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        std::fs::create_dir_all(&dir).expect("scratch subdir");
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `(name, origin)` of every import, in address order.
fn imports(binary: &LoadedBinary) -> Vec<(String, String)> {
    let mut imports: Vec<_> = binary
        .functions
        .iter()
        .filter(|function| function.is_import)
        .map(|function| {
            (
                function.address,
                function.name.clone(),
                function.origin.clone(),
            )
        })
        .collect();
    imports.sort();
    imports
        .into_iter()
        .map(|(_, name, origin)| (name, origin.unwrap_or_default()))
        .collect()
}

fn load(bytes: Vec<u8>, path: &str, library_dirs: &[PathBuf]) -> LoadedBinary {
    LoadedBinary::from_bytes_with_options(
        bytes,
        path.to_string(),
        &LoadOptions {
            library_dirs,
            ..LoadOptions::default()
        },
    )
    .expect("load importer")
}

/// base 100: 100 imsOpen, 101 hole, 102 unnamed, 103 imsRead.
fn isgdi_slots() -> [Slot; 4] {
    [
        Slot::Named("imsOpen"),
        Slot::Hole,
        Slot::Unnamed,
        Slot::Named("imsRead"),
    ]
}

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).expect("write fixture");
}

#[test]
fn ordinals_are_named_from_the_export_table_of_the_dll_on_the_library_path() {
    let scratch = Scratch::new("named");
    let libs = scratch.dir("libs");
    // The file's case differs from the import's: Windows matches either way.
    write(
        &libs,
        "isgdi32.dll",
        &exporter(MACHINE_X86, 100, &isgdi_slots()),
    );
    let importer = importer(MACHINE_X86, "ISGDI32.DLL", &[103, 100, 102, 101, 9]);
    let binary = load(importer, "synthetic-importer.exe", &[libs]);

    let imports = imports(&binary);
    let names: Vec<&str> = imports.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "ISGDI32.DLL!imsRead",
            "ISGDI32.DLL!imsOpen",
            // Present in the DLL but without a name: unknown, not invented.
            "ISGDI32.DLL!ISGDI32.DLL:Ordinal_102",
            // Not exported at all, and past the table: also unknown.
            "ISGDI32.DLL!ISGDI32.DLL:Ordinal_101",
            "ISGDI32.DLL!ISGDI32.DLL:Ordinal_9",
            "ISGDI32.DLL!ByName",
        ]
    );

    // The name carries its evidence: which file, and a digest of its bytes.
    let origin = &imports[0].1;
    assert!(
        origin.starts_with("pe-import-table;ordinal=export-table:isgdi32.dll@blake3:"),
        "{origin}"
    );
    assert!(
        imports[2]
            .1
            .contains("unresolved:unnamed-in:isgdi32.dll@blake3:")
    );
    assert!(
        imports[3]
            .1
            .contains("unresolved:not-exported-by:isgdi32.dll@blake3:")
    );
    assert!(
        imports[4]
            .1
            .contains("unresolved:not-exported-by:isgdi32.dll@blake3:")
    );
    // An import by name has no ordinal to explain.
    assert_eq!(imports[5].1, "pe-import-table");

    // The same name reaches every consumer of the loader's facts.
    let slot = binary
        .functions
        .iter()
        .find(|function| function.name == "ISGDI32.DLL!imsRead")
        .expect("imsRead import")
        .address;
    assert_eq!(
        binary.iat_symbols.get(&slot).map(String::as_str),
        Some("ISGDI32.DLL!imsRead")
    );
}

#[test]
fn without_the_dll_every_ordinal_stays_an_explicit_unknown() {
    let scratch = Scratch::new("missing");
    let empty = scratch.dir("empty");
    let importer = importer(MACHINE_X86, "ISGDI32.DLL", &[103, 100]);
    let binary = load(importer, "synthetic-importer.exe", &[empty]);
    let imports = imports(&binary);
    assert_eq!(imports[0].0, "ISGDI32.DLL!ISGDI32.DLL:Ordinal_103");
    assert_eq!(imports[1].0, "ISGDI32.DLL!ISGDI32.DLL:Ordinal_100");
    for (_, origin) in &imports[..2] {
        assert_eq!(
            origin,
            "pe-import-table;ordinal=unresolved:library-not-found"
        );
    }
}

#[test]
fn the_importers_own_directory_is_searched_first_and_the_library_path_after() {
    let scratch = Scratch::new("order");
    let app = scratch.dir("app");
    let libs = scratch.dir("libs");
    let other = scratch.dir("other");
    write(
        &app,
        "IMPORTER.EXE",
        &importer(MACHINE_X86, "ISGDI32.DLL", &[100]),
    );
    write(
        &app,
        "ISGDI32.DLL",
        &exporter(MACHINE_X86, 100, &[Slot::Named("fromApp")]),
    );
    write(
        &libs,
        "ISGDI32.DLL",
        &exporter(MACHINE_X86, 100, &[Slot::Named("fromLibs")]),
    );
    write(
        &other,
        "ISGDI32.DLL",
        &exporter(MACHINE_X86, 100, &[Slot::Named("fromOther")]),
    );

    let app_exe = app.join("IMPORTER.EXE");
    let bytes = std::fs::read(&app_exe).expect("importer");
    let binary = load(
        bytes.clone(),
        app_exe.to_str().unwrap(),
        &[libs.clone(), other.clone()],
    );
    assert_eq!(imports(&binary)[0].0, "ISGDI32.DLL!fromApp");

    // Without a sibling, the directories given win in the order given.
    std::fs::remove_file(app.join("ISGDI32.DLL")).expect("remove");
    let binary = load(
        bytes.clone(),
        app_exe.to_str().unwrap(),
        &[libs.clone(), other.clone()],
    );
    assert_eq!(imports(&binary)[0].0, "ISGDI32.DLL!fromLibs");
    let binary = load(bytes, app_exe.to_str().unwrap(), &[other, libs]);
    assert_eq!(imports(&binary)[0].0, "ISGDI32.DLL!fromOther");

    // The same file loaded from disk finds its sibling with no option at all.
    write(
        &app,
        "ISGDI32.DLL",
        &exporter(MACHINE_X86, 100, &[Slot::Named("fromApp")]),
    );
    let binary = LoadedBinary::from_file(&app_exe).expect("load from file");
    assert_eq!(imports(&binary)[0].0, "ISGDI32.DLL!fromApp");
}

#[test]
fn a_file_that_cannot_be_the_dll_does_not_end_the_search() {
    let scratch = Scratch::new("unusable");
    let junk = scratch.dir("junk");
    let arm = scratch.dir("arm");
    let good = scratch.dir("good");
    write(&junk, "ISGDI32.DLL", b"this is not a PE file");
    write(
        &arm,
        "ISGDI32.DLL",
        &exporter(MACHINE_ARM, 100, &[Slot::Named("wrongMachine")]),
    );
    write(
        &good,
        "ISGDI32.DLL",
        &exporter(MACHINE_X86, 100, &[Slot::Named("right")]),
    );
    let importer = importer(MACHINE_X86, "ISGDI32.DLL", &[100]);

    let binary = load(
        importer.clone(),
        "synthetic-importer.exe",
        &[junk.clone(), arm.clone(), good.clone()],
    );
    assert_eq!(imports(&binary)[0].0, "ISGDI32.DLL!right");

    // With only unusable files, the reason is recorded, never a name.
    let binary = load(importer.clone(), "synthetic-importer.exe", &[junk]);
    assert_eq!(
        imports(&binary)[0],
        (
            "ISGDI32.DLL!ISGDI32.DLL:Ordinal_100".to_string(),
            "pe-import-table;ordinal=unresolved:library-not-a-pe".to_string()
        )
    );
    let binary = load(importer, "synthetic-importer.exe", &[arm]);
    assert_eq!(
        imports(&binary)[0].1,
        "pe-import-table;ordinal=unresolved:library-architecture-mismatch"
    );
}

#[test]
fn a_library_that_does_not_name_an_ordinal_overrides_the_bundled_corpus() {
    // ws2_32 ordinal 1 is `accept` in the bundled corpus: without a library
    // file that is the evidence. With a file that exports it unnamed, the
    // file is the answer about this build, and the corpus is not consulted.
    let scratch = Scratch::new("corpus");
    let empty = scratch.dir("empty");
    let libs = scratch.dir("libs");
    write(
        &libs,
        "ws2_32.dll",
        &exporter(MACHINE_X86, 1, &[Slot::Unnamed]),
    );
    let importer = importer(MACHINE_X86, "WS2_32.dll", &[1]);

    let binary = load(importer.clone(), "synthetic-importer.exe", &[empty]);
    assert_eq!(
        imports(&binary)[0],
        (
            "WS2_32.dll!accept".to_string(),
            "pe-import-table;ordinal=bundled-corpus".to_string()
        )
    );

    let binary = load(importer, "synthetic-importer.exe", &[libs]);
    assert_eq!(imports(&binary)[0].0, "WS2_32.dll!WS2_32.dll:Ordinal_1");
    assert!(
        imports(&binary)[0]
            .1
            .contains("unresolved:unnamed-in:ws2_32.dll@blake3:")
    );
}

#[test]
fn an_import_naming_a_path_reads_nothing_outside_the_search_directories() {
    let scratch = Scratch::new("traversal");
    let libs = scratch.dir("libs");
    write(
        &scratch.0,
        "ISGDI32.DLL",
        &exporter(MACHINE_X86, 100, &[Slot::Named("escaped")]),
    );
    let importer = importer(MACHINE_X86, "..\\ISGDI32.DLL", &[100]);
    let binary = load(importer, "synthetic-importer.exe", &[libs]);
    assert_eq!(
        imports(&binary)[0].1,
        "pe-import-table;ordinal=unresolved:library-not-found"
    );
}
