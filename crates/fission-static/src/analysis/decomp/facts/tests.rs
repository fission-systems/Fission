use super::*;
use fission_cspec::RegisterNamer;
use fission_loader::loader::types::{DwarfLocalVar, DwarfLocation, DwarfParamInfo};
use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_signatures::fidbf::{FidbfDatabase, FidbfFunction, FidbfLibrary};

/// Serialize tests that construct a `RuntimeSleighFrontend` -- mirrors
/// `function_discovery::tests::sleigh_runtime_discovery_lock`, whose doc
/// comment notes parallel-harness flakes from concurrent x86-64 decode
/// init.
fn sleigh_runtime_facts_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// End-to-end proof that `ingest_signature_matches_with_databases` --
/// the SLEIGH-based FID replacement for the old, broken
/// `fission_signatures::fid` hash/decoder pipeline -- actually turns a
/// hash match into a `StrongFid` name fact. A real bundled `.fidbf`
/// database's hashes are far too build-specific to reliably reproduce
/// from a freshly compiled test binary (every attempt this session
/// against real databases came back "no match", expected per FID's own
/// design -- see `PROJECT.md`), so this uses a synthetic in-memory
/// database instead, seeded with the exact full hash
/// (`0x37783a7364fbdfe5`) already validated byte-for-byte against real
/// Ghidra 12.0.4 for `55 48 89 e5 b8 2a 00 00 00 5d c3` (`push rbp; mov
/// rbp,rsp; mov eax,0x2a; pop rbp; ret`) in
/// Confirms the bundled third-party-library FID databases
/// (`get_library_fid_paths` -> DIE `Library` detection wiring) are real,
/// readable databases, not just filenames that happen to resolve -- at
/// least one must yield a library row.
///
/// Both forms are accepted because both are load-bearing: what ships is the
/// packed pair, and `LazyFidDatabase::open` is what the runtime reaches for
/// first, so testing only `parse_fidbf` would assert against a file that is
/// absent everywhere except a tree with `utils/source/`.
#[test]
fn library_fid_databases_are_parseable() {
    if fission_core::test_inputs::installed_fid_dir().is_none() {
        return;
    }
    use fission_signatures::fidbf::fpk_store::LazyFidDatabase;

    let paths = fission_core::PATHS.get_library_fid_paths(true, "OpenSSL");
    assert!(!paths.is_empty(), "expected a bundled OpenSSL FID database");
    let mut parsed_any = false;
    for path in &paths {
        if let Some(lazy) = LazyFidDatabase::open(path) {
            assert!(
                lazy.has_any_library(),
                "{} opened but has no libraries",
                path.display()
            );
            parsed_any = true;
            continue;
        }
        if let Ok(db) = fission_signatures::fidbf::parse_fidbf(path) {
            assert!(
                !db.libraries.is_empty(),
                "{} parsed but has no libraries",
                path.display()
            );
            parsed_any = true;
        }
    }
    assert!(parsed_any, "none of {paths:?} opened successfully");
}

/// A version-9 `.sig` with one module: a fixed `prefix`, no CRC span,
/// `length` bytes long, naming its first byte `name` and needing each
/// `(offset, name)` of `references`.
fn flirt_sig(prefix: &[u8], name: &str, length: u8, references: &[(u8, &str)]) -> Vec<u8> {
    let mut out = b"IDASGN".to_vec();
    out.extend([9, 0]); // version, x86
    out.extend(7u32.to_le_bytes());
    out.extend([1, 0, 0, 0, 0, 0, 1, 0, 0, 0]); // os, app, features, n_functions, crc
    out.extend([0u8; 12]);
    out.push(4); // library name length
    out.extend(0u16.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    out.extend(32u16.to_le_bytes());
    out.extend(b"test");
    out.extend([1, prefix.len() as u8, 0]); // one node, no variable bytes
    out.extend(prefix);
    out.extend([0, 0, 0, 0, length, 0]); // leaf: crc_len 0, crc 0, module length, name offset 0
    out.extend(name.as_bytes());
    if references.is_empty() {
        out.push(0); // no more names, tails, references or modules
    } else {
        out.push(0x04); // references follow
        out.push(references.len() as u8);
        for (offset, callee) in references {
            out.extend([*offset, callee.len() as u8]);
            out.extend(callee.as_bytes());
        }
    }
    out
}

fn flirt_sig_for_prologue(name: &str, length: u8) -> Vec<u8> {
    flirt_sig(&[0x55, 0x48, 0x89, 0xe5], name, length, &[])
}

fn flirt_test_binary(arch: &str, name: &str, size: u64, is_64bit: bool) -> LoadedBinary {
    let func_bytes: [u8; 11] = [
        0x55, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3,
    ];
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[0x100..0x100 + func_bytes.len()].copy_from_slice(&func_bytes);
    let mut binary =
        LoadedBinaryBuilder::new("flirt_test.bin".to_string(), DataBuffer::Heap(bytes))
            .format("ELF")
            .image_base(0x400000)
            .entry_point(0x401100)
            .arch_spec(arch)
            .is_64bit(is_64bit)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic binary");
    binary.functions = vec![FunctionInfo {
        address: 0x401100,
        name: name.to_string(),
        size,
        ..Default::default()
    }];
    binary.rebuild_function_indices();
    binary
}

fn flirt_sig_file(sig: &[u8]) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fission-flirt-facts-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("test.sig");
    std::fs::write(&path, sig).unwrap();
    (dir, path)
}

#[test]
fn flirt_names_an_unnamed_function_and_ranks_below_every_symbol() {
    let binary = flirt_test_binary("x86:LE:64:default", "sub_401100", 11, true);
    let (dir, path) = flirt_sig_file(&flirt_sig_for_prologue("_answer", 11));
    let mut store = FactStore::from_binary_without_signature_matches(&binary);
    store.ingest_flirt_matches_from(&binary, &[path]);
    assert_eq!(store.resolved_name(0x401100), Some("_answer"));
    assert_eq!(
        store.chosen_name_fact(0x401100).map(|f| f.provenance),
        Some(FactProvenance::Flirt)
    );
    assert!(
        name_fact_priority(FactProvenance::Flirt)
            < name_fact_priority(FactProvenance::BinarySymbol)
    );
    assert!(
        name_fact_priority(FactProvenance::Flirt)
            > name_fact_priority(FactProvenance::WeakAutogenerated)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn flirt_scan_reports_what_it_named_without_touching_the_binary() {
    let binary = flirt_test_binary("x86:LE:64:default", "sub_401100", 11, true);
    let (dir, path) = flirt_sig_file(&flirt_sig_for_prologue("_answer", 11));
    let scan = FactStore::flirt_scan_from(&binary, &[path.clone()]);
    assert_eq!(scan.databases, 1);
    assert_eq!(scan.matches.len(), 1);
    let hit = &scan.matches[0];
    assert_eq!(hit.address, 0x401100);
    assert_eq!(hit.name, "_answer");
    assert_eq!(hit.library, "test");
    assert_eq!((hit.module_length, hit.module_offset), (11, 0));
    // The loaded binary keeps the name it had: only facts carry the new one.
    assert_eq!(
        binary.function_at_exact(0x401100).map(|f| f.name.as_str()),
        Some("sub_401100")
    );

    // A function a symbol names is not FLIRT's to report.
    let named = flirt_test_binary("x86:LE:64:default", "real_symbol", 11, true);
    let scan = FactStore::flirt_scan_from(&named, &[path]);
    assert_eq!(scan.databases, 1, "the file was read, so a search happened");
    assert!(scan.matches.is_empty());

    // Nothing readable: no search is claimed.
    let (dir2, bad) = flirt_sig_file(b"not a signature");
    let scan = FactStore::flirt_scan_from(&binary, &[bad]);
    assert_eq!(scan.databases, 0);
    assert!(scan.matches.is_empty());
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir2);
}

#[test]
fn flirt_never_renames_a_function_a_symbol_names() {
    let binary = flirt_test_binary("x86:LE:64:default", "real_symbol", 11, true);
    let (dir, path) = flirt_sig_file(&flirt_sig_for_prologue("_answer", 11));
    let mut store = FactStore::from_binary_without_signature_matches(&binary);
    store.ingest_flirt_matches_from(&binary, &[path]);
    assert_ne!(store.resolved_name(0x401100), Some("_answer"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn flirt_refuses_a_module_longer_than_the_function() {
    let binary = flirt_test_binary("x86:LE:64:default", "sub_401100", 11, true);
    let (dir, path) = flirt_sig_file(&flirt_sig_for_prologue("_too_long", 100));
    let mut store = FactStore::from_binary_without_signature_matches(&binary);
    store.ingest_flirt_matches_from(&binary, &[path]);
    assert_ne!(store.resolved_name(0x401100), Some("_too_long"));
    let _ = std::fs::remove_dir_all(dir);
}

/// A caller at 0x401100 (`push rbp; mov rbp,rsp; <call_opcode> rel32; pop rbp; ret`)
/// and a callee at 0x401200 (`xor eax,eax; ret`).
fn flirt_call_binary(call_opcode: u8, target: u64) -> LoadedBinary {
    let rel32 = (target as i64 - (0x401100 + 9)) as i32;
    let mut caller = vec![0x55, 0x48, 0x89, 0xe5, call_opcode];
    caller.extend(rel32.to_le_bytes());
    caller.extend([0x5d, 0xc3]);
    flirt_call_binary_with(caller, "sub_401200")
}

/// [`flirt_call_binary`] with the caller's bytes given, and the callee's
/// (`xor eax,eax; ret` at 0x401200) name.
fn flirt_call_binary_with(caller: Vec<u8>, callee_name: &str) -> LoadedBinary {
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[0x100..0x100 + caller.len()].copy_from_slice(&caller);
    bytes[0x200..0x203].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    let mut binary =
        LoadedBinaryBuilder::new("flirt_call.bin".to_string(), DataBuffer::Heap(bytes))
            .format("ELF")
            .image_base(0x400000)
            .entry_point(0x401100)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic binary");
    binary.functions = vec![
        FunctionInfo {
            address: 0x401100,
            name: "sub_401100".to_string(),
            size: caller.len() as u64,
            ..Default::default()
        },
        FunctionInfo {
            address: 0x401200,
            name: callee_name.to_string(),
            size: 3,
            ..Default::default()
        },
    ];
    binary.rebuild_function_indices();
    binary
}

/// Both modules in one directory: `_callee` (`31 c0 c3`) and `_caller`
/// (`55 48 89 e5`) needing a reference at offset 5 named `wanted`.
fn flirt_call_sigs(wanted: &str) -> (std::path::PathBuf, Vec<std::path::PathBuf>) {
    let (dir, callee) = flirt_sig_file(&flirt_sig(&[0x31, 0xc0, 0xc3], "_callee", 3, &[]));
    let caller = dir.join("caller.sig");
    std::fs::write(
        &caller,
        flirt_sig(&[0x55, 0x48, 0x89, 0xe5], "_caller", 11, &[(5, wanted)]),
    )
    .unwrap();
    (dir, vec![callee, caller])
}

fn flirt_names(
    binary: &LoadedBinary,
    paths: &[std::path::PathBuf],
) -> (Option<String>, Option<String>) {
    let mut store = FactStore::from_binary_without_signature_matches(binary);
    store.ingest_flirt_matches_from(binary, paths);
    (
        store.resolved_name(0x401100).map(str::to_string),
        store.resolved_name(0x401200).map(str::to_string),
    )
}

/// A function at 0x401100 that calls through an import slot --
/// `push rbp; mov rbp,rsp; <opcode> [slot]; pop rbp; ret` in 64-bit code
/// (`[rip+disp]`), `push ebp; mov ebp,esp; ...` in 32-bit code (`[abs]`) --
/// with the loader's import table naming `slots`. `second` is the byte after
/// `FF` (`15` is `call [mem]`, `25` is `jmp [mem]`).
fn flirt_import_binary(
    is_64bit: bool,
    second: u8,
    slot: u64,
    slots: &[(u64, &str)],
) -> LoadedBinary {
    let mut caller: Vec<u8> = if is_64bit {
        vec![0x55, 0x48, 0x89, 0xe5, 0xff, second]
    } else {
        vec![0x55, 0x89, 0xe5, 0xff, second]
    };
    let operand = if is_64bit {
        let next_ip = 0x401100 + caller.len() as u64 + 4;
        (slot as i64 - next_ip as i64) as i32 as u32
    } else {
        slot as u32
    };
    caller.extend(operand.to_le_bytes());
    caller.extend([0x5d, 0xc3]);
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[0x100..0x100 + caller.len()].copy_from_slice(&caller);
    let mut binary =
        LoadedBinaryBuilder::new("flirt_import.bin".to_string(), DataBuffer::Heap(bytes))
            .format("PE")
            .image_base(0x400000)
            .entry_point(0x401100)
            .arch_spec(if is_64bit {
                "x86:LE:64:default"
            } else {
                "x86:LE:32:default"
            })
            .is_64bit(is_64bit)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_iat_symbols(
                slots
                    .iter()
                    .map(|&(address, name)| (address, name.to_string()))
                    .collect(),
            )
            .build()
            .expect("synthetic binary");
    binary.functions = vec![FunctionInfo {
        address: 0x401100,
        name: "sub_401100".to_string(),
        size: caller.len() as u64,
        ..Default::default()
    }];
    binary.rebuild_function_indices();
    binary
}

/// The name FLIRT gives the function at 0x401100 of [`flirt_import_binary`]
/// when the module `_uses_import` needs a reference named `wanted` at the
/// operand.
fn flirt_import_name(binary: &LoadedBinary, wanted: &str) -> Option<String> {
    let is_64bit = binary.is_64bit;
    let (prefix, operand_at, length): (&[u8], u8, u8) = if is_64bit {
        (&[0x55, 0x48, 0x89, 0xe5], 6, 12)
    } else {
        (&[0x55, 0x89, 0xe5], 5, 11)
    };
    let (dir, path) = flirt_sig_file(&flirt_sig(
        prefix,
        "_uses_import",
        length,
        &[(operand_at, wanted)],
    ));
    let mut store = FactStore::from_binary_without_signature_matches(binary);
    store.ingest_flirt_matches_from(binary, &[path]);
    let name = store.resolved_name(0x401100).map(str::to_string);
    let _ = std::fs::remove_dir_all(dir);
    name.filter(|name| name != "sub_401100")
}

#[test]
fn flirt_names_nothing_when_a_global_variable_reference_could_say_otherwise() {
    // `push rbp; mov rbp,rsp; mov eax, 0x2a; pop rbp; ret`: the `mov`'s
    // operand at offset 5 is an immediate here, but a signature calls it a
    // reference all the same, and nothing can say what it refers to.
    let binary = flirt_test_binary("x86:LE:64:default", "sub_401100", 11, true);
    let prefix = [0x55, 0x48, 0x89, 0xe5];
    let name_with = |sigs: &[Vec<u8>]| {
        let files: Vec<_> = sigs.iter().map(|sig| flirt_sig_file(sig)).collect();
        let paths: Vec<_> = files.iter().map(|(_, path)| path.clone()).collect();
        let mut store = FactStore::from_binary_without_signature_matches(&binary);
        store.ingest_flirt_matches_from(&binary, &paths);
        let name = store.resolved_name(0x401100).map(str::to_string);
        for (dir, _) in files {
            let _ = std::fs::remove_dir_all(dir);
        }
        name
    };
    let plain = flirt_sig(&prefix, "_plain", 11, &[]);
    let rival = flirt_sig(&prefix, "_rival", 11, &[(5, "_global")]);
    // Alone, the module without references names the function ...
    assert_eq!(name_with(&[plain.clone()]).as_deref(), Some("_plain"));
    // ... a module that needs a global is never accepted ...
    assert_eq!(name_with(&[rival.clone()]).as_deref(), Some("sub_401100"));
    // ... and it keeps its sibling from claiming the function.
    assert_eq!(name_with(&[plain, rival]).as_deref(), Some("sub_401100"));
}

/// A PE whose load configuration puts the security cookie at 0x401800
/// (unless `with_cookie` is false) and whose function at 0x401300 reads the
/// variable at `reads`: `mov eax, [reads]; ret` in 32-bit code,
/// `mov rax, [rip+disp]; ret` in 64-bit code.
fn flirt_cookie_binary(is_64bit: bool, reads: u64, with_cookie: bool) -> LoadedBinary {
    let function: Vec<u8> = if is_64bit {
        let disp = (reads as i64 - (0x401300 + 7)) as i32;
        [&[0x48, 0x8b, 0x05][..], &disp.to_le_bytes(), &[0xc3]].concat()
    } else {
        [&[0x8b, 0x05][..], &(reads as u32).to_le_bytes(), &[0xc3]].concat()
    };
    flirt_cookie_binary_with(is_64bit, function, with_cookie)
}

/// [`flirt_cookie_binary`] with the function's bytes given.
fn flirt_cookie_binary_with(is_64bit: bool, function: Vec<u8>, with_cookie: bool) -> LoadedBinary {
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[..0x200].fill(0);
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let optional = 0x80 + 24;
    bytes[optional..optional + 2]
        .copy_from_slice(&(if is_64bit { 0x20bu16 } else { 0x10b }).to_le_bytes());
    let directories = optional + if is_64bit { 112 } else { 96 };
    bytes[directories - 4..directories].copy_from_slice(&16u32.to_le_bytes());
    let entry = directories + 10 * 8;
    bytes[entry..entry + 4].copy_from_slice(&0x1200u32.to_le_bytes());
    bytes[0x200..0x204].copy_from_slice(&0x60u32.to_le_bytes());
    if with_cookie {
        if is_64bit {
            bytes[0x258..0x260].copy_from_slice(&0x401800u64.to_le_bytes());
        } else {
            bytes[0x23c..0x240].copy_from_slice(&0x401800u32.to_le_bytes());
        }
    }
    bytes[0x300..0x300 + function.len()].copy_from_slice(&function);
    let mut binary =
        LoadedBinaryBuilder::new("flirt_cookie.exe".to_string(), DataBuffer::Heap(bytes))
            .format("PE")
            .image_base(0x400000)
            .entry_point(0x401300)
            .arch_spec(if is_64bit {
                "x86:LE:64:default"
            } else {
                "x86:LE:32:default"
            })
            .is_64bit(is_64bit)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic PE");
    binary.functions = vec![FunctionInfo {
        address: 0x401300,
        name: "sub_401300".to_string(),
        size: function.len() as u64,
        ..Default::default()
    }];
    binary.rebuild_function_indices();
    binary
}

/// What FLIRT names the function of [`flirt_cookie_binary`] when a module
/// `_check` needs `variable` as the global it reads, and, with `sibling`,
/// a module `_plain` with the same bytes needs nothing.
fn flirt_cookie_name(binary: &LoadedBinary, variable: &str, sibling: bool) -> Option<String> {
    let (prefix, operand_at, length): (&[u8], u8, u8) = if binary.is_64bit {
        (&[0x48, 0x8b, 0x05], 3, 8)
    } else {
        (&[0x8b, 0x05], 2, 7)
    };
    let mut sigs = vec![flirt_sig(
        prefix,
        "_check",
        length,
        &[(operand_at, variable)],
    )];
    if sibling {
        sigs.push(flirt_sig(prefix, "_plain", length, &[]));
    }
    let files: Vec<_> = sigs.iter().map(|sig| flirt_sig_file(sig)).collect();
    let paths: Vec<_> = files.iter().map(|(_, path)| path.clone()).collect();
    let mut store = FactStore::from_binary_without_signature_matches(binary);
    store.ingest_flirt_matches_from(binary, &paths);
    let name = store.resolved_name(0x401300).map(str::to_string);
    for (dir, _) in files {
        let _ = std::fs::remove_dir_all(dir);
    }
    name.filter(|name| name != "sub_401300")
}

#[test]
fn flirt_confirms_the_security_cookie_by_the_address_the_pe_declares() {
    for (is_64bit, spelling) in [(false, "___security_cookie"), (true, "__security_cookie")] {
        let binary = flirt_cookie_binary(is_64bit, 0x401800, true);
        assert_eq!(
            flirt_cookie_name(&binary, spelling, false).as_deref(),
            Some("_check"),
            "{spelling}"
        );
    }
}

#[test]
fn flirt_refuses_a_cookie_reference_the_address_contradicts() {
    for is_64bit in [false, true] {
        let spelling = if is_64bit {
            "__security_cookie"
        } else {
            "___security_cookie"
        };
        let cookie = flirt_cookie_binary(is_64bit, 0x401800, true);
        let elsewhere = flirt_cookie_binary(is_64bit, 0x401900, true);
        // The module says the cookie, the code reads another variable; or the
        // module says another variable, the code reads the cookie. Either way
        // the module is out, and a sibling without references may name the
        // function (an unverifiable module would have vetoed it).
        for (binary, variable) in [(&elsewhere, spelling), (&cookie, "_some_other_global")] {
            assert_eq!(flirt_cookie_name(binary, variable, false), None);
            assert_eq!(
                flirt_cookie_name(binary, variable, true).as_deref(),
                Some("_plain")
            );
        }
        // A variable nothing names, read at another address: it cannot be
        // checked, so it is no match but still a rival.
        assert_eq!(
            flirt_cookie_name(&elsewhere, "_some_other_global", false),
            None
        );
        assert_eq!(
            flirt_cookie_name(&elsewhere, "_some_other_global", true),
            None
        );
        // A PE that declares no cookie leaves even the right name unconfirmed.
        let none = flirt_cookie_binary(is_64bit, 0x401800, false);
        assert_eq!(flirt_cookie_name(&none, spelling, false), None);
        assert_eq!(flirt_cookie_name(&none, spelling, true), None);
    }
}

/// A version-9 `.sig` module `name` of `length` bytes after a fixed
/// `prefix`, with more public names `inner` (`(offset delta, name)`).
fn flirt_sig_with_inner(prefix: &[u8], name: &str, length: u8, inner: &[(u8, &str)]) -> Vec<u8> {
    let mut out = flirt_sig(prefix, name, length, &[]);
    // `flirt_sig` ends the name with a flags byte of 0 (nothing follows):
    // make it "more public names", then add each name and its own flags.
    out.pop();
    out.push(0x01);
    for (i, (delta, inner_name)) in inner.iter().enumerate() {
        out.push(*delta);
        out.extend(inner_name.as_bytes());
        out.push(if i + 1 < inner.len() { 0x01 } else { 0 });
    }
    out
}

#[test]
fn flirt_does_not_read_an_e8_that_is_a_modrm_byte_as_a_call() {
    // `push rbp; mov rbp,rsp; sub eax, imm32; pop rbp; ret`: the `e8` after
    // `81` is the ModRM byte of `sub`, and its operand, read as a call's
    // `rel32`, would land on the callee at 0x401200.
    let imm = (0x401200i64 - (0x401100 + 10)) as i32;
    let mut sub = vec![0x55, 0x48, 0x89, 0xe5, 0x81, 0xe8];
    sub.extend(imm.to_le_bytes());
    sub.extend([0x5d, 0xc3]);
    let (dir, mut paths) = flirt_call_sigs("_callee");
    let caller = dir.join("sub_caller.sig");
    std::fs::write(
        &caller,
        flirt_sig(&[0x55, 0x48, 0x89, 0xe5], "_caller", 12, &[(6, "_callee")]),
    )
    .unwrap();
    paths.retain(|path| !path.ends_with("caller.sig"));
    paths.push(caller);
    // A real `call` at the same offset names the caller, so the sig is sound ...
    let mut call = vec![0x55, 0x48, 0x89, 0xe5, 0xe8];
    call.extend(((0x401200i64 - (0x401100 + 9)) as i32).to_le_bytes());
    call.extend([0x5d, 0xc3, 0x90]);
    let call_binary = flirt_call_binary_with(call, "sub_401200");
    // ... the sig wants the operand at 5 for a call, so use an offset-5 module.
    let (dir5, paths5) = flirt_call_sigs("_callee");
    assert_eq!(
        flirt_names(&call_binary, &paths5).0.as_deref(),
        Some("_caller")
    );
    // The `sub` is no call: its operand is not a reference to anything.
    let sub_binary = flirt_call_binary_with(sub, "sub_401200");
    assert_eq!(
        flirt_names(&sub_binary, &paths).0.as_deref(),
        Some("sub_401100")
    );
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir5);
}

#[test]
fn flirt_reads_a_rip_relative_variable_from_the_instructions_real_end() {
    // `cmp dword [rip+disp], 0; ret`: an immediate follows the displacement,
    // so the address is relative to the end of the whole instruction.
    let cookie = 0x401800i64;
    let name_with = |end_adjust: i64| {
        let disp = (cookie - (0x401300 + 7) + end_adjust) as i32;
        let mut function = vec![0x83, 0x3d];
        function.extend(disp.to_le_bytes());
        function.extend([0x00, 0xc3]);
        let binary = flirt_cookie_binary_with(true, function, true);
        let (dir, path) = flirt_sig_file(&flirt_sig(
            &[0x83, 0x3d],
            "_check",
            8,
            &[(2, "__security_cookie")],
        ));
        let mut store = FactStore::from_binary_without_signature_matches(&binary);
        store.ingest_flirt_matches_from(&binary, &[path]);
        let name = store.resolved_name(0x401300).map(str::to_string);
        let _ = std::fs::remove_dir_all(dir);
        name
    };
    // The displacement counted from the real end reaches the cookie ...
    assert_eq!(name_with(0).as_deref(), Some("_check"));
    // ... and one counted from the end of the displacement (one byte short) does not.
    assert_eq!(name_with(1).as_deref(), Some("sub_401300"));
}

#[test]
fn flirt_matches_a_callee_by_its_demangled_name() {
    // The loader demangles names; a module's reference keeps the decorated one.
    let decorated = "?foo@@YAXH@Z";
    let demangled = fission_loader::loader::demangle::demangle(decorated);
    assert_ne!(demangled, decorated, "the name must demangle for this test");
    let binary = flirt_call_binary_with(
        {
            let mut caller = vec![0x55, 0x48, 0x89, 0xe5, 0xe8];
            caller.extend(((0x401200i64 - (0x401100 + 9)) as i32).to_le_bytes());
            caller.extend([0x5d, 0xc3]);
            caller
        },
        &demangled,
    );
    let (dir, path) = flirt_sig_file(&flirt_sig(
        &[0x55, 0x48, 0x89, 0xe5],
        "_caller",
        11,
        &[(5, decorated)],
    ));
    assert_eq!(flirt_names(&binary, &[path]).0.as_deref(), Some("_caller"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn flirt_waits_for_a_callee_named_in_the_same_round() {
    // `_plain` needs nothing; `_rival` needs a call to `_callee`. The callee
    // is only named in round 0, so in round 0 the rival cannot be told from
    // a mismatch and must not let `_plain` claim the caller.
    let caller = {
        let mut caller = vec![0x55, 0x48, 0x89, 0xe5, 0xe8];
        caller.extend(((0x401200i64 - (0x401100 + 9)) as i32).to_le_bytes());
        caller.extend([0x5d, 0xc3]);
        caller
    };
    let names_with = |callee_module: &str, wanted: &str| {
        let binary = flirt_call_binary_with(caller.clone(), "sub_401200");
        let prefix = [0x55, 0x48, 0x89, 0xe5];
        let files = [
            flirt_sig_file(&flirt_sig(&[0x31, 0xc0, 0xc3], callee_module, 3, &[])),
            flirt_sig_file(&flirt_sig(&prefix, "_plain", 11, &[])),
            flirt_sig_file(&flirt_sig(&prefix, "_rival", 11, &[(5, wanted)])),
        ];
        let paths: Vec<_> = files.iter().map(|(_, path)| path.clone()).collect();
        let result = flirt_names(&binary, &paths);
        for (dir, _) in files {
            let _ = std::fs::remove_dir_all(dir);
        }
        result
    };
    // The callee turns out to be `_callee`: the rival holds and disagrees
    // with `_plain`, so the caller has no single answer.
    assert_eq!(
        names_with("_callee", "_callee"),
        (Some("sub_401100".to_string()), Some("_callee".to_string()))
    );
    // The callee turns out to be something else: the rival fails, `_plain` stands.
    assert_eq!(
        names_with("_other", "_callee"),
        (Some("_plain".to_string()), Some("_other".to_string()))
    );
}

/// Two functions, 0x401100 (`A`, 0x30 bytes, so 0x401120 lies inside it) and
/// 0x401120 (`B`, `xor eax,eax; ret`).
fn flirt_nested_binary() -> LoadedBinary {
    let mut bytes = vec![0x90u8; 0x1000];
    bytes[0x100..0x104].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    bytes[0x120..0x123].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    let mut binary =
        LoadedBinaryBuilder::new("flirt_nested.bin".to_string(), DataBuffer::Heap(bytes))
            .format("ELF")
            .image_base(0x400000)
            .entry_point(0x401100)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic binary");
    binary.functions = vec![
        FunctionInfo {
            address: 0x401100,
            name: "sub_401100".to_string(),
            size: 0x30,
            ..Default::default()
        },
        FunctionInfo {
            address: 0x401120,
            name: "sub_401120".to_string(),
            size: 3,
            ..Default::default()
        },
    ];
    binary.rebuild_function_indices();
    binary
}

#[test]
fn flirt_gives_an_address_one_record_when_its_proposals_agree_and_none_when_they_do_not() {
    let binary = flirt_nested_binary();
    let a = flirt_sig_with_inner(&[0x55, 0x48, 0x89, 0xe5], "_a", 0x30, &[(0x20, "_b")]);
    let scan_with = |b_name: &str| {
        let files = [
            flirt_sig_file(&a),
            flirt_sig_file(&flirt_sig(&[0x31, 0xc0, 0xc3], b_name, 3, &[])),
        ];
        let paths: Vec<_> = files.iter().map(|(_, path)| path.clone()).collect();
        let scan = FactStore::flirt_scan_from(&binary, &paths);
        for (dir, _) in files {
            let _ = std::fs::remove_dir_all(dir);
        }
        scan
    };
    // `A` names B `_b` from inside, and B's own module says `_b` too: one record.
    let agree = scan_with("_b");
    let at_b: Vec<_> = agree
        .matches
        .iter()
        .filter(|m| m.address == 0x401120)
        .collect();
    assert_eq!(at_b.len(), 1, "{:?}", agree.matches);
    assert_eq!((at_b[0].name.as_str(), at_b[0].module_offset), ("_b", 0));
    // B's own module says `_c`: the two cannot both be right, B gets nothing,
    // and `A` keeps its name.
    let disagree = scan_with("_c");
    assert!(disagree.matches.iter().all(|m| m.address != 0x401120));
    assert!(
        disagree
            .matches
            .iter()
            .any(|m| m.address == 0x401100 && m.name == "_a")
    );
}

#[test]
fn flirt_confirms_a_reference_through_an_import_slot_by_name() {
    let slot = 0x402000;
    let imports = [(slot, "KERNEL32.dll!GetLastError")];
    // 64-bit: the operand is relative to the next instruction, the module
    // spells the import `__imp_...`; `call [mem]` and `jmp [mem]` both count.
    for second in [0x15, 0x25] {
        let binary = flirt_import_binary(true, second, slot, &imports);
        assert_eq!(
            flirt_import_name(&binary, "__imp_GetLastError").as_deref(),
            Some("_uses_import"),
            "64-bit FF {second:02x}"
        );
    }
    // 32-bit: the operand is the slot's address, the module spells it plain.
    let binary = flirt_import_binary(false, 0x15, slot, &imports);
    assert_eq!(
        flirt_import_name(&binary, "GetLastError").as_deref(),
        Some("_uses_import")
    );
}

#[test]
fn flirt_leaves_a_function_unnamed_when_the_import_does_not_hold() {
    let slot = 0x402000;
    let imports = [(slot, "KERNEL32.dll!GetLastError")];
    let binary = flirt_import_binary(true, 0x15, slot, &imports);
    // The module wants a different import than the slot holds.
    assert_eq!(flirt_import_name(&binary, "__imp_SetLastError"), None);
    // A prefix is not a name: `GetLastErrorEx` is not `GetLastError`.
    assert_eq!(flirt_import_name(&binary, "__imp_GetLastErrorEx"), None);
    // The slot is not in the import table.
    let unknown = flirt_import_binary(true, 0x15, 0x402100, &imports);
    assert_eq!(flirt_import_name(&unknown, "__imp_GetLastError"), None);
    // The bytes before the operand are not `call [mem]` / `jmp [mem]`.
    let not_indirect = flirt_import_binary(true, 0x35, slot, &imports);
    assert_eq!(flirt_import_name(&not_indirect, "__imp_GetLastError"), None);
    // An import by ordinal has no name to match.
    let ordinal = [(slot, "KERNEL32.dll!Ordinal_12")];
    let by_ordinal = flirt_import_binary(true, 0x15, slot, &ordinal);
    assert_eq!(flirt_import_name(&by_ordinal, "__imp_GetLastError"), None);
}

#[test]
fn flirt_resolves_a_reference_once_the_callee_is_named() {
    let binary = flirt_call_binary(0xe8, 0x401200);
    let (dir, paths) = flirt_call_sigs("_callee");
    // The caller can only be named in the second round, from the callee's name.
    assert_eq!(
        flirt_names(&binary, &paths),
        (Some("_caller".to_string()), Some("_callee".to_string()))
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn flirt_leaves_a_caller_unnamed_when_its_reference_does_not_hold() {
    let (dir, paths) = flirt_call_sigs("_callee");
    // The call lands on a function nothing named.
    let elsewhere = flirt_call_binary(0xe8, 0x401300);
    assert_eq!(
        flirt_names(&elsewhere, &paths).0.as_deref(),
        Some("sub_401100")
    );
    // The operand is not preceded by a call or jmp opcode.
    let not_a_call = flirt_call_binary(0x90, 0x401200);
    assert_eq!(
        flirt_names(&not_a_call, &paths).0.as_deref(),
        Some("sub_401100")
    );
    let _ = std::fs::remove_dir_all(dir);

    // The module wants a different callee than the one called.
    let binary = flirt_call_binary(0xe8, 0x401200);
    let (dir, paths) = flirt_call_sigs("_other");
    assert_eq!(
        flirt_names(&binary, &paths).0.as_deref(),
        Some("sub_401100")
    );
    assert_eq!(flirt_names(&binary, &paths).1.as_deref(), Some("_callee"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn flirt_follows_a_jmp_rel32_thunk_the_same_way() {
    let binary = flirt_call_binary(0xe9, 0x401200);
    let (dir, paths) = flirt_call_sigs("_callee");
    assert_eq!(flirt_names(&binary, &paths).0.as_deref(), Some("_caller"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn flirt_is_x86_only_and_ignores_a_missing_or_bad_file() {
    let arm = flirt_test_binary("ARM:LE:32:v8", "sub_401100", 11, false);
    let (dir, path) = flirt_sig_file(&flirt_sig_for_prologue("_answer", 11));
    let mut store = FactStore::from_binary_without_signature_matches(&arm);
    store.ingest_flirt_matches_from(&arm, &[path.clone()]);
    assert_ne!(store.resolved_name(0x401100), Some("_answer"));

    let x86 = flirt_test_binary("x86:LE:64:default", "sub_401100", 11, true);
    std::fs::write(&path, b"not a signature file").unwrap();
    let mut store = FactStore::from_binary_without_signature_matches(&x86);
    store.ingest_flirt_matches_from(&x86, &[path, dir.join("missing.sig")]);
    assert_ne!(store.resolved_name(0x401100), Some("_answer"));
    let _ = std::fs::remove_dir_all(dir);
}

/// `fission-sleigh`'s `fid_full_hash_matches_ghidra_exactly_for_register_only_function`.
#[test]
fn fid_signature_match_ingests_strong_fid_name_fact() {
    let _lock = sleigh_runtime_facts_lock();

    let (binary, databases) = known_prologue_fixture("fid_test.bin");
    let mut store = FactStore::default();
    store.ingest_signature_matches_with_databases(&binary, &databases);

    assert_eq!(store.resolved_name(0x401100), Some("known_prologue"));
    assert_eq!(
        store.chosen_name_fact(0x401100).map(|f| f.provenance),
        Some(FactProvenance::StrongFid)
    );
}

/// FID's relation context needs the xref index, and the control-flow facts
/// it has just had assembled swept the executable sections for their own
/// edges. The index is read off that sweep: the sections are decoded once.
#[test]
fn fid_matching_sweeps_the_executable_sections_once() {
    use crate::analysis::xrefs::shared_sweep_tests::code_sweeps;
    let _lock = sleigh_runtime_facts_lock();

    let (mut binary, databases) = known_prologue_fixture("fid_one_sweep.bin");
    binary.hash = "fid-one-sweep-fixture".to_string();

    let before = code_sweeps();
    let mut store = FactStore::default();
    store.ingest_signature_matches_with_databases(&binary, &databases);
    // A database knows the function, so the relation context was built.
    assert_eq!(store.resolved_name(0x401100), Some("known_prologue"));
    assert_eq!(code_sweeps() - before, 1);

    // The facts are assembled by now, so there is no sweep to read the
    // index off: it sweeps for itself, and the names are the same.
    let before = code_sweeps();
    let mut again = FactStore::default();
    again.ingest_signature_matches_with_databases(&binary, &databases);
    assert_eq!(again.resolved_name(0x401100), Some("known_prologue"));
    assert_eq!(code_sweeps() - before, 1);
}

/// One function, and a synthetic database that knows its FID full hash as
/// `known_prologue`.
fn known_prologue_fixture(file_name: &str) -> (LoadedBinary, [FidDatabase; 1]) {
    let func_bytes: [u8; 11] = [
        0x55, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3,
    ];
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[0x100..0x100 + func_bytes.len()].copy_from_slice(&func_bytes);

    let mut binary = LoadedBinaryBuilder::new(file_name.to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .image_base(0x400000)
        .entry_point(0x401100)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic binary");
    binary.functions = vec![FunctionInfo {
        address: 0x401100,
        name: "sub_401100".to_string(),
        size: func_bytes.len() as u64,
        is_import: false,
        is_export: false,
        ..Default::default()
    }];

    // specific_hash deliberately doesn't match the query's (always 0,
    // since the specific hash isn't implemented yet) -- proves the
    // realistic no-bonus path, not an accidental 0==0 coincidence.
    let database = FidbfDatabase::new(
        "synthetic".to_string(),
        vec![FidbfLibrary {
            key: 1,
            family_name: "synthetic_libc".to_string(),
            version: "1.0".to_string(),
            variant: String::new(),
            ghidra_version: "12.0.4".to_string(),
            language_id: "x86:LE:64:default".to_string(),
            language_version: 1,
            language_minor_version: 0,
            compiler_spec_id: "gcc".to_string(),
        }],
        vec![FidbfFunction {
            key: 1,
            library_id: 1,
            name: "known_prologue".to_string(),
            full_hash: 0x37783a7364fbdfe5,
            specific_hash: 0xdead_beef,
            code_unit_size: 20, // clears FID_ACCEPT_THRESHOLD on its own
            entry_point: 0,
            has_terminator: true,
            specific_hash_additional_size: 0,
            domain_path: String::new(),
            flags: 0,
            auto_pass: false,
            auto_fail: false,
            force_specific: false,
            force_relation: false,
        }],
        vec![],
    );

    // The synthetic database is the eager form; matching does not care
    // which form a database came from.
    (binary, [FidDatabase::Eager(Box::new(database))])
}

/// The loader keeps an ELF symbol and the `.eh_frame` FDE for the same code
/// as two entries. FID decodes and hashes that address once, but naming
/// eligibility stays per entry: an export at the address is not renamed,
/// while the unnamed FDE entry beside it still is, as before.
#[test]
fn fid_hashes_a_shared_address_once_but_keeps_each_entrys_naming_eligibility() {
    let _lock = sleigh_runtime_facts_lock();

    let func_bytes: [u8; 11] = [
        0x55, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3,
    ];
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[0x100..0x100 + func_bytes.len()].copy_from_slice(&func_bytes);
    let mut binary =
        LoadedBinaryBuilder::new("fid_dup_test.bin".to_string(), DataBuffer::Heap(bytes))
            .format("ELF")
            .image_base(0x400000)
            .entry_point(0x401100)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic binary");
    binary.functions = vec![
        FunctionInfo {
            address: 0x401100,
            name: "exported".to_string(),
            size: func_bytes.len() as u64,
            is_export: true,
            kind: Some("code".to_string()),
            ..Default::default()
        },
        FunctionInfo {
            address: 0x401100,
            size: func_bytes.len() as u64,
            kind: Some("eh_frame".to_string()),
            ..Default::default()
        },
    ];
    assert_eq!(crate::analysis::distinct_code_entries(&binary), vec![0]);

    let database = FidbfDatabase::new(
        "synthetic".to_string(),
        vec![FidbfLibrary {
            key: 1,
            family_name: "synthetic_libc".to_string(),
            version: "1.0".to_string(),
            variant: String::new(),
            ghidra_version: "12.0.4".to_string(),
            language_id: "x86:LE:64:default".to_string(),
            language_version: 1,
            language_minor_version: 0,
            compiler_spec_id: "gcc".to_string(),
        }],
        vec![FidbfFunction {
            key: 1,
            library_id: 1,
            name: "known_prologue".to_string(),
            full_hash: 0x37783a7364fbdfe5,
            specific_hash: 0xdead_beef,
            code_unit_size: 20,
            entry_point: 0,
            has_terminator: true,
            specific_hash_additional_size: 0,
            domain_path: String::new(),
            flags: 0,
            auto_pass: false,
            auto_fail: false,
            force_specific: false,
            force_relation: false,
        }],
        vec![],
    );
    let mut store = FactStore::default();
    let databases = [FidDatabase::Eager(Box::new(database))];
    store.ingest_signature_matches_with_databases(&binary, &databases);

    // Hashing only the first (exported, ineligible) entry would leave no
    // FID fact here at all.
    assert_eq!(store.resolved_name(0x401100), Some("known_prologue"));
    assert_eq!(
        store.chosen_name_fact(0x401100).map(|f| f.provenance),
        Some(FactProvenance::StrongFid)
    );
}

fn functiondb_record_json(code: &[u8], symbol: &str) -> String {
    let hash: String = fission_util::sha256::sha256(code)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    serde_json::json!({
        "schema_version": 1,
        "dataset": "functions/test/1/linux-x86_64-gcc-13.3.0/O2",
        "library": {"name": "testlib", "version": "1", "license": "MIT"},
        "target": {
            "architecture": "x86_64",
            "os": "linux",
            "abi": "sysv",
            "endianness": "little",
            "pointer_bits": 64
        },
        "build": {
            "compiler": "gcc",
            "compiler_version": "13.3.0",
            "optimization": "O2",
            "flags": ["-g", "-O2"]
        },
        "object": "test.o",
        "symbol": symbol,
        "binding": "global",
        "address": 0,
        "size": code.len(),
        "source": {"file": "test.c", "line": 7},
        "code_sha256": hash,
        "normalized_code_sha256": hash,
        "relocation_count": 0,
        "relocations": []
    })
    .to_string()
}

#[test]
fn functiondb_match_restores_an_unnamed_function() {
    let code: [u8; 11] = [
        0x55, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3,
    ];
    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[0x100..0x100 + code.len()].copy_from_slice(&code);
    let mut binary =
        LoadedBinaryBuilder::new("functiondb.bin".to_string(), DataBuffer::Heap(bytes))
            .format("ELF")
            .image_base(0x400000)
            .entry_point(0x401100)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic binary");
    binary.functions = vec![FunctionInfo {
        address: 0x401100,
        size: code.len() as u64,
        kind: Some("code".to_string()),
        ..Default::default()
    }];
    let record = functiondb_record_json(&code, "restored_name");
    let pack = fission_signatures::fpk::pack_with(
        &[format!("restored_name|{record}")],
        fission_signatures::functiondb::FUNCTION_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );
    let database = FunctionDatabase::from_bytes(pack, "test.fpk").expect("FunctionDB");
    let mut store = FactStore::default();
    store.ingest_functiondb_matches_with_databases(&binary, &[database]);
    assert_eq!(store.resolved_name(0x401100), Some("restored_name"));
    assert_eq!(
        store.chosen_name_fact(0x401100).map(|fact| fact.provenance),
        Some(FactProvenance::StrongFunctionDb)
    );

    // Two names sharing the same bytes are ambiguous: do not guess.
    let record_two = functiondb_record_json(&code, "alias_name");
    let pack_ambiguous = fission_signatures::fpk::pack_with(
        &[
            format!("restored_name|{record}"),
            format!("alias_name|{record_two}"),
        ],
        fission_signatures::functiondb::FUNCTION_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );
    let ambiguous =
        FunctionDatabase::from_bytes(pack_ambiguous, "ambiguous.fpk").expect("FunctionDB");
    let mut ambiguous_store = FactStore::default();
    ambiguous_store.ingest_functiondb_matches_with_databases(&binary, &[ambiguous]);
    assert_eq!(ambiguous_store.resolved_name(0x401100), None);
}
fn synthetic_linux_elf(code: &[u8], name: &str) -> LoadedBinary {
    use fission_core::architecture::ArchitectureDescriptor;

    let mut bytes = vec![0xCCu8; 0x1000];
    bytes[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let note: [u8; 32] = [
        0x04, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, b'G', b'N', b'U',
        0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    bytes[0x80..0xA0].copy_from_slice(&note);
    bytes[0x100..0x100 + code.len()].copy_from_slice(code);
    let mut binary = LoadedBinaryBuilder::new(name.to_string(), DataBuffer::Heap(bytes))
        .format("ELF64")
        .image_base(0x400000)
        .entry_point(0x401100)
        .arch_spec("x86:LE:64:default")
        .architecture(ArchitectureDescriptor::new(
            "x86",
            "little",
            64,
            "default",
            Some("gcc".to_string()),
            "synthetic",
        ))
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".note.ABI-tag".to_string(),
            virtual_address: 0x400080,
            virtual_size: 32,
            file_offset: 0x80,
            file_size: 32,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .add_function(FunctionInfo {
            address: 0x401100,
            size: code.len() as u64,
            kind: Some("code".to_string()),
            ..Default::default()
        })
        .build()
        .expect("synthetic binary");
    binary
}

/// The function in the mini FKB generation with `operand` in its relocation
/// slot. It is long enough outside that slot for its bytes to identify it.
fn mini_function(operand: [u8; 4]) -> Vec<u8> {
    [
        &[0x55, 0x48, 0x89, 0xE5, 0xB8][..],
        &operand,
        &[0x83, 0xC0, 0x01].repeat(9),
        &[0x5D, 0xC3],
    ]
    .concat()
}

#[test]
fn fkb_knowledge_restores_an_unnamed_function() {
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    let binary = synthetic_linux_elf(&code, "fkb.bin");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-knowledge/tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&fixture).expect("mini FKB generation");
    let mut store = FactStore::default();
    store.ingest_fkb_matches_with_knowledge(&binary, &knowledge);
    assert_eq!(store.resolved_name(0x401100), Some("restored_fkb_name"));
    assert_eq!(
        store.chosen_name_fact(0x401100).map(|fact| fact.provenance),
        Some(FactProvenance::StrongFunctionDb)
    );
    let fact = store
        .chosen_name_fact(0x401100)
        .expect("chosen FKB name fact");
    let provenance = fact
        .knowledge_provenance
        .as_ref()
        .expect("FKB name fact preserves claim provenance");
    assert!(provenance.generation_id.starts_with("phase1/mini/"));
    assert_eq!(provenance.generation_manifest_sha256.len(), 64);
    assert_eq!(provenance.claims.len(), 1);
    assert!(provenance.claims[0].claim_sha256.is_some());
    assert!(provenance.claims[0].record_sha256.is_some());
    assert!(!provenance.evidence_refs.is_empty());
    assert_eq!(provenance.trust.verification, "tested");
    assert_eq!(provenance.trust.consumer_policy, "strong_hint");
    let records = store.knowledge_records_for(0x401100);
    let statuses = records
        .iter()
        .filter(|record| record.kind == KnowledgeKind::FunctionName)
        .map(|record| record.status)
        .collect::<Vec<_>>();
    assert!(statuses.contains(&KnowledgeStatus::Candidate));
    assert!(statuses.contains(&KnowledgeStatus::Eligible));
    assert!(statuses.contains(&KnowledgeStatus::Applied));
    let applied = records
        .iter()
        .find(|record| {
            record.kind == KnowledgeKind::FunctionName && record.status == KnowledgeStatus::Applied
        })
        .expect("applied name record");
    assert_eq!(applied.source, FKB_SOURCE);
    assert_eq!(
        applied.provenance.as_ref().map(|p| &p.entity_id),
        Some(&provenance.entity_id)
    );
}

/// A shared library has no ABI tag note; the glibc versions it references are
/// what show that it targets Linux.
#[test]
fn fkb_knowledge_restores_a_function_in_a_shared_library() {
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    let mut binary = synthetic_linux_elf(&code, "fkb-shared.so");
    binary
        .sections
        .retain(|section| section.name != ".note.ABI-tag");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-knowledge/tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&fixture).expect("mini FKB generation");

    let mut store = FactStore::default();
    store.ingest_fkb_matches_with_knowledge(&binary, &knowledge);
    assert_eq!(store.resolved_name(0x401100), None, "no Linux evidence");

    binary
        .symbol_version_names
        .insert("memcpy".to_owned(), "GLIBC_2.14".to_owned());
    let mut store = FactStore::default();
    store.ingest_fkb_matches_with_knowledge(&binary, &knowledge);
    assert_eq!(store.resolved_name(0x401100), Some("restored_fkb_name"));
}

#[test]
fn fkb_duplicate_function_address_uses_first_entry() {
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    let mut binary = synthetic_linux_elf(&code, "fkb-duplicate-address.bin");
    binary.functions = vec![
        FunctionInfo {
            address: 0x401100,
            size: code.len() as u64,
            kind: Some("code".to_string()),
            ..Default::default()
        },
        FunctionInfo {
            address: 0x401100,
            name: "second_non_generic".to_string(),
            size: code.len() as u64,
            kind: Some("code".to_string()),
            ..Default::default()
        },
    ];
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-knowledge/tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&fixture).expect("mini FKB generation");
    let mut store = FactStore::default();
    store.ingest_fkb_matches_with_knowledge(&binary, &knowledge);
    assert_eq!(store.resolved_name(0x401100), Some("restored_fkb_name"));
}

#[test]
fn fkb_duplicate_address_first_entry_import_is_excluded_consistently() {
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    let mut binary = synthetic_linux_elf(&code, "fkb-import-first.bin");
    binary.functions = vec![
        FunctionInfo {
            address: 0x401100,
            name: "imported".to_string(),
            size: code.len() as u64,
            is_import: true,
            kind: Some("code".to_string()),
            ..Default::default()
        },
        FunctionInfo {
            address: 0x401100,
            size: code.len() as u64,
            kind: Some("code".to_string()),
            ..Default::default()
        },
    ];
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-knowledge/tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&fixture).expect("mini FKB generation");
    let mut store = FactStore::default();
    store.ingest_fkb_matches_with_knowledge(&binary, &knowledge);
    assert_eq!(store.resolved_name(0x401100), Some("restored_fkb_name"));
    assert!(!store.knowledge_records_for(0x401100).is_empty());
}

#[test]
fn fkb_knowledge_restores_linked_function_using_relocations() {
    let linked = mini_function([0x3C, 0x12, 0x00, 0x00]);
    let binary = synthetic_linux_elf(&linked, "fkb-linked.bin");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-knowledge/tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&fixture).expect("mini FKB generation");
    let mut store = FactStore::default();
    store.ingest_fkb_matches_with_knowledge(&binary, &knowledge);
    assert_eq!(store.resolved_name(0x401100), Some("restored_fkb_name"));
}

#[test]
fn fkb_and_legacy_functiondb_name_conflict_is_not_restored() {
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    let binary = synthetic_linux_elf(&code, "fkb-conflict.bin");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-knowledge/tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&fixture).expect("mini FKB generation");
    let record = functiondb_record_json(&code, "legacy_conflicting_name");
    let pack = fission_signatures::fpk::pack_with(
        &[format!("legacy_conflicting_name|{record}")],
        fission_signatures::functiondb::FUNCTION_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );
    let legacy = FunctionDatabase::from_bytes(pack, "legacy.fpk").expect("FunctionDB");
    let mut store = FactStore::default();
    store.ingest_reconciled_functiondb_matches(&binary, Some(&knowledge), &[legacy]);
    assert_eq!(store.resolved_name(0x401100), None);
    let records = store.knowledge_records_for(0x401100);
    assert!(records.iter().all(|record| {
        !(record.kind == KnowledgeKind::FunctionName && record.status == KnowledgeStatus::Applied)
    }));
    let ambiguous = records
        .iter()
        .filter(|record| {
            record.kind == KnowledgeKind::FunctionName
                && record.status == KnowledgeStatus::Ambiguous
        })
        .collect::<Vec<_>>();
    assert!(ambiguous.iter().any(|record| record.source == FKB_SOURCE));
    assert!(
        ambiguous
            .iter()
            .any(|record| record.source == LEGACY_FUNCTIONDB_SOURCE)
    );
    assert!(ambiguous.iter().any(|record| record.provenance.is_some()));
    assert!(ambiguous.iter().any(|record| record.provenance.is_none()));
}

fn inferred_type(name: &str, metadata_address: u64, fields: Vec<(&str, u32)>) -> InferredTypeInfo {
    InferredTypeInfo {
        name: name.to_string(),
        mangled_name: String::new(),
        kind: "struct".to_string(),
        source: "test".to_string(),
        fields: fields
            .into_iter()
            .map(|(field, offset)| InferredFieldInfo {
                name: field.to_string(),
                type_name: "int".to_string(),
                offset,
                size: 4,
            })
            .collect(),
        size: 0,
        metadata_address,
        vtables: Vec::new(),
        bases: Vec::new(),
    }
}

#[test]
fn manual_name_wins_over_other_sources() {
    let mut store = FactStore::default();
    store.ingest_name_fact(0x401000, "KnownApi".into(), FactProvenance::StrongFid);
    store.ingest_name_fact(0x401000, "UserChosen".into(), FactProvenance::UserRename);
    assert_eq!(store.resolved_name(0x401000), Some("UserChosen"));
}

#[test]
fn metadata_type_fields_win_over_loader_fields() {
    let mut store = FactStore {
        loader_type_facts: Arc::new(vec![inferred_type("Widget", 0, vec![("loader_field", 4)])]),
        ..FactStore::default()
    };
    store.ingest_native_function_types(
        0x401000,
        vec![inferred_type("Widget", 0x1234, vec![("metadata_field", 4)])],
    );

    let merged = store.merged_inferred_types(0x401000);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].fields[0].name, "metadata_field");
}

#[test]
fn snapshot_carries_chosen_name_and_dwarf_info() {
    let mut store = FactStore::default();
    store.ingest_name_fact(
        0x401000,
        "sub_401000".into(),
        FactProvenance::WeakAutogenerated,
    );
    store.ingest_name_fact(0x401000, "KnownName".into(), FactProvenance::BinarySymbol);
    Arc::make_mut(&mut store.dwarf_functions).insert(
        0x401000,
        DwarfFunctionInfo {
            address: 0x401000,
            name: "KnownName".into(),
            return_type: Some("int".into()),
            params: Vec::new(),
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        },
    );

    let snapshot = store.function_facts_snapshot(0x401000);
    assert_eq!(
        snapshot.chosen_name.as_ref().map(|fact| fact.name.as_str()),
        Some("KnownName")
    );
    assert!(snapshot.dwarf_info.is_some());
}

#[test]
fn lightweight_binary_facts_keep_loader_names_without_fid_scan() {
    let binary = LoadedBinaryBuilder::new("single.bin".to_string(), DataBuffer::Heap(vec![]))
        .format("PE")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_function(FunctionInfo {
            name: "single_target".to_string(),
            address: 0x401000,
            ..Default::default()
        })
        .build()
        .expect("build test binary");

    let store = FactStore::from_binary_without_signature_matches(&binary);
    assert_eq!(store.resolved_name(0x401000), Some("single_target"));
    assert!(store.get_cached_decoded_function(0x401000).is_none());
}

/// Memory regression guard: a long-lived session holds a
/// `LoadedBinary` and a `FactStore` built from it side by side for the
/// session's entire lifetime, so `FactStore::from_binary` must *share*
/// `binary.dwarf_functions`/`pdb_functions` (both already `Arc`-wrapped
/// on `LoadedBinary`) rather than deep-clone them -- an independent copy
/// here is pure standing per-session duplication, not a one-off cost.
#[test]
fn from_binary_shares_dwarf_and_pdb_function_allocations_with_loaded_binary() {
    let mut binary = LoadedBinaryBuilder::new("sample.exe".to_string(), DataBuffer::Heap(vec![]))
        .format("PE")
        .is_64bit(true)
        .build()
        .expect("build test binary");
    Arc::make_mut(&mut binary.dwarf_functions).insert(
        0x401000,
        DwarfFunctionInfo {
            address: 0x401000,
            name: "KnownName".into(),
            return_type: None,
            params: Vec::new(),
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        },
    );

    let store = FactStore::from_binary(&binary);

    assert!(
        Arc::ptr_eq(&binary.dwarf_functions, &store.dwarf_functions),
        "FactStore::from_binary must share the same dwarf_functions allocation, not clone it"
    );
    assert!(
        Arc::ptr_eq(&binary.pdb_functions, &store.pdb_functions),
        "FactStore::from_binary must share the same pdb_functions allocation, not clone it"
    );
}

#[test]
fn fact_store_clones_isolate_learned_facts_but_share_decode_cache() {
    let mut original = FactStore::default();
    let clone = original.clone();
    original.ingest_name_fact(
        0x401000,
        "learned_name".to_string(),
        FactProvenance::WeakAutogenerated,
    );

    assert_eq!(original.resolved_name(0x401000), Some("learned_name"));
    assert_eq!(clone.resolved_name(0x401000), None);

    let decoded = Arc::new(DecodedPcodeFunction {
        function: PcodeFunction { blocks: Vec::new() },
        instructions: Vec::new(),
        decoded_instructions: 0,
        stop_reason: DecodeStopReason::TerminalControlFlow,
        template_source_counts: std::collections::BTreeMap::new(),
        reachable_instruction_addresses: Vec::new(),
        instruction_lengths: std::collections::BTreeMap::new(),
        inferred_indirect_edges: std::collections::BTreeMap::new(),
        indirect_targets: std::collections::BTreeSet::new(),
    });
    original.cache_decoded_function_if_complete(0x401000, &decoded);
    assert!(clone.get_cached_decoded_function(0x401000).is_some());
}

#[test]
fn snapshot_counts_native_and_loader_type_facts_separately() {
    let mut store = FactStore {
        loader_type_facts: Arc::new(vec![inferred_type("LoaderType", 0, vec![])]),
        ..FactStore::default()
    };
    store.ingest_native_function_types(0x401000, vec![inferred_type("NativeType", 0x1234, vec![])]);

    let snapshot = store.function_facts_snapshot(0x401000);
    assert_eq!(snapshot.native_type_fact_count(), 1);
    assert_eq!(snapshot.loader_type_fact_count(), 1);
}

#[test]
fn snapshot_counts_dwarf_type_facts_from_function_info() {
    let mut store = FactStore::default();
    Arc::make_mut(&mut store.dwarf_functions).insert(
        0x401000,
        DwarfFunctionInfo {
            address: 0x401000,
            name: "main".into(),
            return_type: Some("int".into()),
            params: vec![DwarfParamInfo {
                byte_size: None,
                name: "argc".into(),
                type_name: "int".into(),
                location: DwarfLocation::Unknown,
            }],
            variadic: false,
            local_vars: vec![DwarfLocalVar {
                name: "tmp".into(),
                type_name: "int".into(),
                location: DwarfLocation::Unknown,
                scope: None,
            }],
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        },
    );

    let snapshot = store.function_facts_snapshot(0x401000);
    assert_eq!(snapshot.dwarf_type_fact_count(), 3);
    assert_eq!(snapshot.pdb_type_fact_count(), 0);
}

#[test]
fn one_overflowing_section_does_not_cost_the_other_program_facts() {
    let binary = LoadedBinaryBuilder::new("fixture.elf".into(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .is_64bit(true)
        .add_sections([
            SectionInfo {
                name: ".text".into(),
                virtual_address: 0x401000,
                virtual_size: 0x100,
                file_offset: 0,
                file_size: 0,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
            // `start + size` runs past the end of the address space.
            SectionInfo {
                name: ".bad".into(),
                virtual_address: 0xFFFF_FFFF_FFFF_F000,
                virtual_size: 0x2000,
                file_offset: 0,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            },
        ])
        .add_function(FunctionInfo {
            name: "known_function".into(),
            address: 0x401000,
            size: 8,
            ..FunctionInfo::default()
        })
        .build()
        .expect("build fixture");

    let store = FactStore::from_binary_without_signature_matches(&binary);
    assert_eq!(store.resolved_name(0x401000), Some("known_function"));
    assert_eq!(store.program().functions().len(), 1);
    assert_eq!(store.program().memory_blocks().len(), 1);
    let rejected = store.rejected_program_rows();
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    assert_eq!(rejected[0].name.as_deref(), Some(".bad"));
}

#[test]
fn fact_stores_share_the_same_program_snapshot() {
    use fission_loader::{FunctionInfo, loader::DataBuffer};

    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "fixture.exe".into(),
        DataBuffer::Heap(vec![]),
    )
    .add_function(FunctionInfo {
        name: "known_function".into(),
        address: 0x401000,
        size: 8,
        ..FunctionInfo::default()
    })
    .build()
    .expect("build fixture");
    let program = Arc::new(
        ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid snapshot from fixture"),
    );
    let first = FactStore::try_from_program(&binary, Arc::clone(&program))
        .expect("matching snapshot joins");
    let second = FactStore::try_from_program(&binary, Arc::clone(&program))
        .expect("matching snapshot joins");
    let first_program = first.program_arc();
    let second_program = second.program_arc();

    assert!(Arc::ptr_eq(&first_program, &second_program));
    assert_eq!(first.resolved_name(0x401000), Some("known_function"));
}

#[test]
fn structuring_hints_do_not_replace_debug_metadata() {
    let mut store = FactStore::default();
    Arc::make_mut(&mut store.dwarf_functions).insert(
        0x401000,
        DwarfFunctionInfo {
            address: 0x401000,
            name: "debug_name".into(),
            return_type: Some("int".into()),
            params: vec![DwarfParamInfo {
                byte_size: None,
                name: "debug_param".into(),
                type_name: "int".into(),
                location: DwarfLocation::Unknown,
            }],
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        },
    );
    store.record_structuring_hints(
        0x401000,
        fission_midend_core::NirFunctionHints {
            param_names: vec!["structural_0".into(), "structural_1".into()],
            return_type_name: Some("uint32_t".into()),
            ..Default::default()
        },
    );
    store.record_structuring_hints(
        0x401000,
        fission_midend_core::NirFunctionHints {
            stack_local_names: HashMap::from([(-8, "recovered_local".into())]),
            ..Default::default()
        },
    );

    assert_eq!(
        store.preferred_debug_function(0x401000).unwrap().params[0].name,
        "debug_param"
    );
    assert_eq!(
        store.structuring_hints(0x401000).unwrap().param_names,
        ["structural_0", "structural_1"]
    );
    assert_eq!(
        store.structuring_hints(0x401000).unwrap().stack_local_names[&-8],
        "recovered_local"
    );
    let snapshot = store.function_facts_snapshot(0x401000);
    assert!(snapshot.dwarf_info.is_some());
    assert!(snapshot.structuring_hints.is_some());
}

fn runtime_callback_test_namer() -> RegisterNamer {
    let options = fission_cspec::NirRenderOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF64".into(),
        calling_convention: fission_core::CallingConvention::SystemVAmd64,
        cspec_param_offsets: Some(vec![56, 48, 16, 8, 128, 136]),
        ..Default::default()
    };
    RegisterNamer::from_options(&options)
}

fn runtime_callback_test_varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

#[test]
fn runtime_callback_requires_import_and_same_block_constant_abi_slot() {
    let callback = 0x401000;
    let import_slot = 0x406000;
    let call_target = runtime_callback_test_varnode(2, 0x100, 8);
    let pcode = PcodeFunction {
        blocks: vec![fission_pcode_ir::PcodeBasicBlock {
            index: 0,
            start_address: 0x400000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x400000,
                    output: Some(runtime_callback_test_varnode(4, 56, 8)),
                    inputs: vec![Varnode::constant(callback as i64, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x400007,
                    output: Some(call_target.clone()),
                    inputs: vec![runtime_callback_test_varnode(3, import_slot, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x40000d,
                    output: None,
                    inputs: vec![call_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    assert_eq!(
        runtime_callback_from_entry_pcode(
            &pcode,
            &runtime_callback_test_namer(),
            &HashSet::from([import_slot]),
            Some(&HashSet::from([callback])),
        ),
        Some(callback)
    );
    assert_eq!(
        runtime_callback_from_entry_pcode(
            &pcode,
            &runtime_callback_test_namer(),
            &HashSet::new(),
            Some(&HashSet::from([callback])),
        ),
        None
    );
    assert_eq!(
        runtime_callback_from_entry_pcode(
            &pcode,
            &runtime_callback_test_namer(),
            &HashSet::from([import_slot]),
            Some(&HashSet::new()),
        ),
        None
    );

    let mut clobbered = pcode.clone();
    clobbered.blocks[0].ops.insert(
        1,
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Copy,
            address: 0x400004,
            output: Some(runtime_callback_test_varnode(4, 56, 8)),
            inputs: vec![runtime_callback_test_varnode(4, 0x200, 8)],
            asm_mnemonic: None,
        },
    );
    assert_eq!(
        runtime_callback_from_entry_pcode(
            &clobbered,
            &runtime_callback_test_namer(),
            &HashSet::from([import_slot]),
            Some(&HashSet::from([callback])),
        ),
        None
    );
}

#[test]
fn libc_start_main_symbol_accepts_version_but_not_nearby_names() {
    assert!(is_libc_start_main_symbol("__libc_start_main"));
    assert!(is_libc_start_main_symbol("__libc_start_main@GLIBC_2.34"));
    assert!(!is_libc_start_main_symbol("libc_start_main"));
    assert!(!is_libc_start_main_symbol("__libc_start_main_wrapper"));
}

#[test]
fn test_load_sidecar_user_renames() {
    use fission_loader::loader::types::{DataBuffer, LoadedBinaryInner};
    use std::collections::HashMap;
    use std::fs;
    use std::sync::Arc;

    let binary_path = std::env::temp_dir().join("fission_test_bin_sidecar.exe");
    fs::write(&binary_path, b"mock").unwrap();

    let sidecar_path = binary_path.with_extension("fission.json");
    let sidecar_json = serde_json::json!({
        "binary_path": binary_path.display().to_string(),
        "user_function_names": {
            "4198400": "custom_name_from_sidecar",
            "0x402000": "hex_name_from_sidecar"
        }
    });
    fs::write(&sidecar_path, serde_json::to_string(&sidecar_json).unwrap()).unwrap();

    let inner = LoadedBinaryInner {
        path: binary_path.display().to_string(),
        hash: "123".to_string(),
        data: Arc::new(DataBuffer::Heap(vec![])),
        arch_spec: "x86:LE:64:default".to_string(),
        load_spec: None,
        architecture: None,
        entry_point: 0,
        image_base: 0,
        functions: Vec::new(),
        sections: Vec::new(),
        is_64bit: true,
        format: "PE".to_string(),
        iat_symbols: HashMap::new(),
        global_symbols: HashMap::new(),
        global_symbol_sizes: HashMap::new(),
        relocation_symbols: HashMap::new(),
        pool_records: Vec::new(),
        function_addr_index: HashMap::new(),
        function_name_index: HashMap::new(),
        functions_sorted: true,
        inferred_types: Vec::new(),
        string_map: HashMap::new(),
        pdb_debug_info: None,
        relocations: Vec::new(),
        rich_header_records: None,
        symbol_versions: HashMap::new(),
        symbol_version_names: HashMap::new(),
        cfg_label_leaders: Vec::new(),
        low_bit_mode_starts: Vec::new(),
        loader_symbols: Vec::new(),
        user_signatures: Default::default(),
        user_comments: Default::default(),
        user_breakpoints: Vec::new(),
        user_watchpoints: Vec::new(),
    };
    let binary = LoadedBinary::from_inner(inner);
    let store = FactStore::from_binary(&binary);

    assert_eq!(
        store.resolved_name(4198400),
        Some("custom_name_from_sidecar")
    );
    assert_eq!(store.resolved_name(0x402000), Some("hex_name_from_sidecar"));

    let _ = fs::remove_file(binary_path);
    let _ = fs::remove_file(sidecar_path);
}

/// The FID sweep decodes every discovered function and *caches* that
/// decode for the decompile pipeline, so its decode-mode choice is not
/// local to FID -- it becomes what gets decompiled. It lifted with a
/// hardcoded `None` context, which on a Thumb-only image (`fixtures/
/// armv7m_thumb_leaf.elf`: Cortex-M vector table, even entry, one leaf
/// function with no `push` prologue) reads every function as ARM and
/// silently succeeds.
#[test]
fn the_fid_decode_cache_holds_thumb_for_a_thumb_only_image() {
    if fission_core::test_inputs::installed_fid_dir().is_none() {
        return;
    }
    use std::path::PathBuf;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/armv7m_thumb_leaf.elf");
    let binary = LoadedBinary::from_file(&path).expect("load ARMv7-M fixture");
    let store = FactStore::from_binary(&binary);

    // With the FID databases installed (checked above) the sweep always
    // runs; caching nothing is the failure, not an absent input.
    let decoded = store
        .get_cached_decoded_function(0x0800_0020)
        .expect("the FID sweep cached no decode for the ARM fixture");
    let addresses: Vec<u64> = decoded.instructions.iter().map(|i| i.address).collect();
    assert_eq!(
        addresses,
        vec![0x0800_0020, 0x0800_0022, 0x0800_0024, 0x0800_0026],
        "FID cached an ARM decode of Thumb bytes: {:?}",
        decoded
            .instructions
            .iter()
            .map(|i| (i.address, i.mnemonic.clone()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn merge_type_fields_preserves_union_members_at_same_offset() {
    let mut existing = vec![InferredFieldInfo {
        name: "i".into(),
        type_name: "int".into(),
        offset: 0,
        size: 4,
    }];
    let incoming = vec![
        InferredFieldInfo {
            name: "f".into(),
            type_name: "float".into(),
            offset: 0,
            size: 4,
        },
        InferredFieldInfo {
            name: "s".into(),
            type_name: "char *".into(),
            offset: 0,
            size: 8,
        },
    ];

    merge_type_fields(&mut existing, incoming, true);
    assert_eq!(existing.len(), 3);
    assert_eq!(existing[0].name, "f");
    assert_eq!(existing[1].name, "i");
    assert_eq!(existing[2].name, "s");
}

#[test]
fn native_metadata_name_fact_beats_weak_autogenerated() {
    let mut store = FactStore::default();
    store.ingest_name_fact(
        0x401120,
        "sub_401120".into(),
        FactProvenance::WeakAutogenerated,
    );
    store.ingest_name_fact(0x401120, "main".into(), FactProvenance::NativeMetadata);

    assert_eq!(store.resolved_name(0x401120), Some("main"));
}
