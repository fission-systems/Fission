//! Unit tests for the dynlink module.

use super::closure::{install_lazy_got, load_shared_libraries_with_paths};
use super::elf_read::{collect_global_symbols, parse_dt_needed};
use super::elf_tables::{aarch64_dynamic_tables, apply_rela_aarch64, elf64_dynamic_tables};
use super::elf32::{EM_ARM, apply_relocations_elf32, elf32_dynamic_tables, elf32_machine};
use super::mapping::map_interpreter;
use super::options::{
    DEFAULT_INTERP_BASE, DynlinkMode, EM_AARCH64, EM_X86_64, PLT_RESOLVER_STUB,
    PLT_RESOLVER_STUB_32, PT_DYNAMIC, PT_LOAD, PltLazyTable, SHARED_LIB_BASE_START,
    is_resolved_got_target, lazy_mark_index, make_lazy_mark, make_lazy_mark_32,
};
use super::prepare::{
    DT_NULL, DT_STRSZ, DT_STRTAB, STB_GLOBAL, STT_FUNC, elf64_has_pt_dynamic, elf64_machine,
    parse_pt_interp, prepare_dynlink,
};
use super::reloc::{
    DT_GNU_HASH, DT_HASH, DT_RELA, DT_RELAENT, DT_RELASZ, DT_SYMENT, DT_SYMTAB, ET_DYN, ET_EXEC,
    R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE, R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_RELATIVE,
    apply_rela_x86_64,
};
use crate::pcode::page_map::prot;
use crate::pcode::state::MachineState;
use fission_loader::loader::LoadedBinary;
use std::path::PathBuf;

/// A directory given through `DynlinkOptions` is searched before the
/// environment's and the system's. (Only `lib_paths` is set, so the
/// process-wide options cannot change what another test in the same
/// process sees about binding or the host interpreter.)
#[test]
fn option_lib_paths_are_searched_first() {
    let first = PathBuf::from("/opt/fission-test-libs");
    let set = super::set_dynlink_options(super::DynlinkOptions {
        lib_paths: vec![first.clone()],
        ..Default::default()
    });
    if set {
        assert_eq!(super::lib_search_paths().first(), Some(&first));
    } else {
        // Another test in this process set them first; the order rule
        // is still that options come before everything else.
        let options = super::DYNLINK_OPTIONS.get().unwrap();
        assert_eq!(
            super::lib_search_paths()[..options.lib_paths.len()],
            options.lib_paths[..]
        );
    }
}

/// Committed under `fixtures/`; a missing copy is a broken checkout.
fn dyn_puts_fixture() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
    assert!(
        path.is_file(),
        "committed fixture missing: {}",
        path.display()
    );
    path
}

fn testdata(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::read(path).expect("read fixture")
}

/// An `ET_EXEC`'s symbol values are addresses already. The main image's
/// were collected with its base added, whatever its type, so a
/// non-PIE executable's own symbols were offered to its libraries at
/// twice their address.
#[test]
fn an_executables_symbols_are_not_biased_by_its_own_base() {
    let data = testdata("x64_needs_prelinked.elf");
    let entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    let binary = LoadedBinary::from_bytes(data, "fixture".into()).unwrap();
    let testdata_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let mut state = MachineState::new();
    let shared = load_shared_libraries_with_paths(&mut state, &binary, &[testdata_dir]).unwrap();
    assert_eq!(shared.globals.get("_start").copied(), Some(entry));
    assert_eq!(shared.identities.len(), 1);
    assert_eq!(shared.identities[0].soname, "x64_prelinked_lib.so");
}

/// Whatever a dynamic image's headers and tables say, reading them is
/// not a panic. Each of these offsets holds a file offset, a size, a
/// count or an index that the readers used in unchecked arithmetic.
#[test]
fn corrupt_dynamic_headers_and_tables_are_read_without_panicking() {
    for name in [
        "x64_dyn_puts.elf",
        "x64_dyn_printf_malloc.elf",
        "x64_needs_prelinked.elf",
        "aarch64_dyn_import.elf",
    ] {
        let original = testdata(name);
        // The ELF header, the program headers, the section headers and
        // the dynamic section: every 8-byte field of each.
        let phoff = u64::from_le_bytes(original[32..40].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(original[56..58].try_into().unwrap()) as usize;
        let shoff = u64::from_le_bytes(original[40..48].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(original[60..62].try_into().unwrap()) as usize;
        let mut regions = vec![(16, 64), (phoff, phoff + phnum * 56)];
        if shoff != 0 {
            regions.push((shoff, shoff + shnum * 64));
        }
        for i in 0..phnum {
            let at = phoff + i * 56;
            if u32::from_le_bytes(original[at..at + 4].try_into().unwrap()) == PT_DYNAMIC {
                let off = u64::from_le_bytes(original[at + 8..at + 16].try_into().unwrap());
                let size = u64::from_le_bytes(original[at + 32..at + 40].try_into().unwrap());
                regions.push((off as usize, (off + size) as usize));
            }
        }
        let mut tried = 0usize;
        for (start, end) in regions {
            for at in (start..end.min(original.len())).step_by(2) {
                for width in [2usize, 4, 8] {
                    if at + width > original.len() {
                        continue;
                    }
                    for fill in [0xFFu8, 0x7F, 0x80] {
                        let mut data = original.clone();
                        data[at..at + width].fill(fill);
                        if width > 1 && fill != 0xFF {
                            // 0x7FFF.. / 0x8000..: just under and over
                            // the signed boundary.
                            data[at..at + width - 1].fill(if fill == 0x7F { 0xFF } else { 0 });
                        }
                        tried += 1;
                        let outcome = std::panic::catch_unwind(|| {
                            let _ = parse_pt_interp(&data);
                            let _ = parse_dt_needed(&data);
                            let _ = collect_global_symbols(&data, 0x1000);
                            let _ = elf64_has_pt_dynamic(&data);
                            let mut state = MachineState::new();
                            let _ = apply_rela_x86_64(&mut state, &data, 0x1000, |_| Some(1));
                            let _ = apply_rela_aarch64(&mut state, &data, 0x1000, |_| Some(1));
                        });
                        assert!(
                            outcome.is_ok(),
                            "{name}: {width} bytes of 0x{fill:02X} at file offset 0x{at:X} panicked"
                        );
                    }
                }
            }
        }
        assert!(tried > 1000, "{name}: the sweep covered {tried} mutations");
    }
}

/// A file cut short anywhere inside its ELF header is an error, not a
/// panic: the table reader indexed the header fields directly before #2375.
#[test]
fn a_truncated_elf_header_is_an_error_not_a_panic() {
    let full = std::fs::read(dyn_puts_fixture()).expect("fixture");
    assert!(
        elf64_dynamic_tables(&full).is_ok(),
        "positive control: the whole file parses"
    );
    for len in 0..64.min(full.len()) {
        let cut = &full[..len];
        let outcome = std::panic::catch_unwind(|| elf64_dynamic_tables(cut).is_err());
        assert_eq!(outcome.ok(), Some(true), "{len}-byte prefix");
    }
}

#[test]
fn parse_interp_from_dyn_puts_fixture() {
    let path = dyn_puts_fixture();
    let data = std::fs::read(&path).unwrap();
    let interp = parse_pt_interp(&data).expect("PT_INTERP");
    assert!(
        interp.contains("ld-musl") || interp.contains("ld-linux"),
        "unexpected interp: {interp}"
    );
}

#[test]
fn prepare_dynlink_defaults_to_hle_without_env() {
    let path = dyn_puts_fixture();
    // Ensure env is off for this unit test (Rust 2024: env mut is unsafe).
    // SAFETY: `remove_var` is unsafe in edition 2024 because the process environment is not thread-
    // safe. This is sound only if no other thread reads or writes the environment meanwhile. That
    // holds under nextest, which runs each test in its own process (the project's default runner);
    // plain `cargo test` runs tests as threads of one process and could race with other tests
    // reading `FISSION_*` variables.
    unsafe {
        std::env::remove_var("FISSION_ENABLE_DYNLINK");
    }
    let binary = LoadedBinary::from_file(&path).unwrap();
    let mut state = MachineState::new();
    let info = prepare_dynlink(&mut state, &binary).unwrap();
    assert_eq!(info.mode, DynlinkMode::HleGot);
    assert!(info.interp_path.is_some());
}

#[test]
fn apply_rela_writes_jump_slots_for_dyn_puts() {
    let path = dyn_puts_fixture();
    let binary = LoadedBinary::from_file(&path).unwrap();
    let mut state = MachineState::new();
    // Map sections like the image loader would.
    let info = crate::os::linux::image_info::load_elf_image(
        &mut state,
        &binary,
        &crate::os::linux::image_info::ProcessArgs::default(),
    )
    .unwrap();
    let data = binary.inner().data.as_slice();
    let mut resolved = 0u64;
    let stats = apply_rela_x86_64(&mut state, data, info.load_addr, |name| {
        if name == "puts" || name == "__libc_start_main" {
            resolved += 1;
            Some(0xFFFFFFF1_00000000 + resolved * 8)
        } else {
            Some(0)
        }
    })
    .expect("apply_rela");
    assert!(
        stats.jump_slot >= 1 || stats.glob_dat >= 1,
        "expected JUMP_SLOT/GLOB_DAT applies: {stats:?}"
    );
}

#[test]
fn parse_dt_needed_from_dyn_puts() {
    let path = dyn_puts_fixture();
    let data = std::fs::read(&path).unwrap();
    let (needed, bind_now) = parse_dt_needed(&data);
    // musl dynamic hello typically needs libc.so
    assert!(
        needed
            .iter()
            .any(|n| n.contains("libc") || n.contains("ld-")),
        "expected libc/ld in DT_NEEDED, got {needed:?}"
    );
    assert!(bind_now, "mini-dynlink defaults BIND_NOW");
}

#[test]
fn lazy_mark_roundtrip() {
    let m = make_lazy_mark(3);
    assert_eq!(lazy_mark_index(m), Some(3));
    let m32 = make_lazy_mark_32(5);
    assert_eq!(lazy_mark_index(m32), Some(5));
    assert!(lazy_mark_index(PLT_RESOLVER_STUB).is_none());
    assert!(lazy_mark_index(PLT_RESOLVER_STUB_32).is_none());
    assert!(lazy_mark_index(0x400000).is_none());
}

#[test]
fn plt_lazy_bind_writes_got() {
    let mut state = MachineState::new();
    let got = 0x1000u64;
    state.page_map.map_region(got, 0x1000, prot::RW, true);
    state
        .write_ram_unwatched(got, &make_lazy_mark(0).to_le_bytes())
        .unwrap();
    let mut table = PltLazyTable::default();
    table.entries.push((got, "puts".into()));
    table.globals.insert("puts".into(), 0x401000);
    let empty = std::collections::HashMap::new();
    let t = table
        .bind_slot(&mut state, 0, 0xFFFFFFF100000000, &empty)
        .unwrap();
    assert_eq!(t, 0x401000);
    let bytes = state.read_space(state.ram_space(), got, 8).unwrap();
    assert_eq!(u64::from_le_bytes(bytes.try_into().unwrap()), 0x401000);
}

#[test]
fn plt_lazy_bind_writes_got_32_does_not_corrupt_adjacent_slot() {
    let mut state = MachineState::new();
    let got = 0x1000u64;
    state.page_map.map_region(got, 0x1000, prot::RW, true);
    // Write sentinel value into adjacent slot (got + 4)
    state
        .write_ram_unwatched(got + 4, &[0xAA, 0xBB, 0xCC, 0xDD])
        .unwrap();
    state
        .write_ram_unwatched(got, &(make_lazy_mark_32(0) as u32).to_le_bytes())
        .unwrap();
    let mut table = PltLazyTable {
        entries: vec![(got, "puts".into())],
        globals: std::collections::HashMap::new(),
        is_64bit: false,
    };
    table.globals.insert("puts".into(), 0x7FFF_1234);
    let empty = std::collections::HashMap::new();
    let t = table.bind_slot(&mut state, 0, 0x7FFF_0000, &empty).unwrap();
    assert_eq!(t, 0x7FFF_1234);
    let bytes = state.read_space(state.ram_space(), got, 4).unwrap();
    assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 0x7FFF_1234);
    // Verify adjacent slot is untouched
    let adj_bytes = state.read_space(state.ram_space(), got + 4, 4).unwrap();
    assert_eq!(adj_bytes, vec![0xAA, 0xBB, 0xCC, 0xDD]);
}

/// On a big-endian guest the lazy marker and the bound target land in
/// the GOT most significant byte first, as the guest's loads read them.
#[test]
fn plt_lazy_got_on_a_big_endian_guest_is_big_endian() {
    let mut state = MachineState::new();
    state.spaces_layout.big_endian = true;
    let got = 0x1000u64;
    state.page_map.map_region(got, 0x1000, prot::RW, true);
    let mut table = PltLazyTable {
        entries: vec![(got, "puts".into())],
        globals: std::collections::HashMap::new(),
        is_64bit: false,
    };
    install_lazy_got(&mut state, &table).unwrap();
    let bytes = state.read_space(state.ram_space(), got, 4).unwrap();
    assert_eq!(bytes, (make_lazy_mark_32(0) as u32).to_be_bytes());

    table.globals.insert("puts".into(), 0x7FFF_1234);
    let empty = std::collections::HashMap::new();
    table.bind_slot(&mut state, 0, 0x7FFF_0000, &empty).unwrap();
    let bytes = state.read_space(state.ram_space(), got, 4).unwrap();
    assert_eq!(bytes, 0x7FFF_1234u32.to_be_bytes());
}

#[test]
fn is_resolved_got_target_filters_magic_and_plt_stubs() {
    // Main-image PLT stubs must NOT count as resolved.
    assert!(!is_resolved_got_target(0x401000));
    assert!(!is_resolved_got_target(0));
    assert!(!is_resolved_got_target(0xFFFFFFF1_0000_0000));
    assert!(!is_resolved_got_target(0x7FFF_0000));
    assert!(!is_resolved_got_target(make_lazy_mark(2)));
    assert!(!is_resolved_got_target(make_lazy_mark_32(2)));
    // Shared-lib slot range used by mini-dynlink.
    assert!(is_resolved_got_target(SHARED_LIB_BASE_START + 0x1234));
}

/// After full image load, RELA JUMP_SLOT writes must stick (map → rela order).
#[test]
fn load_elf_then_rela_jump_slot_persists() {
    let path = dyn_puts_fixture();
    let binary = LoadedBinary::from_file(&path).unwrap();
    let mut state = MachineState::new();
    let info = crate::os::linux::image_info::load_elf_image(
        &mut state,
        &binary,
        &crate::os::linux::image_info::ProcessArgs::default(),
    )
    .unwrap();
    let data = binary.inner().data.as_slice();
    let sentinel = 0x0000_0000_0042_4242u64;
    let stats = apply_rela_x86_64(&mut state, data, info.load_addr, |name| {
        if name == "puts" || name == "__libc_start_main" {
            Some(sentinel)
        } else {
            None
        }
    })
    .expect("apply_rela");
    assert!(
        stats.jump_slot >= 1 || stats.glob_dat >= 1,
        "expected JUMP_SLOT/GLOB_DAT: {stats:?}"
    );
    // At least one iat slot should now hold the sentinel.
    let mut found = false;
    for &addr in binary.inner().iat_symbols.keys() {
        if let Ok(bytes) = state.read_space(state.ram_space(), addr, 8) {
            let v = u64::from_le_bytes(bytes.try_into().unwrap());
            if v == sentinel {
                found = true;
                break;
            }
        }
    }
    assert!(found, "RELA sentinel wiped or not applied to any GOT slot");
}

fn aarch64_dyn_fixture() -> (PathBuf, Vec<u8>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/aarch64_dyn_import.elf");
    let bytes = std::fs::read(&path).expect("read checked-in AArch64 dynamic fixture");
    (path, bytes)
}

fn relocation_entries(data: &[u8]) -> Vec<(u64, u32, i64, usize)> {
    let tables = aarch64_dynamic_tables(data).expect("parse AArch64 dynamic tables");
    tables
        .rela_ranges
        .iter()
        .flat_map(|&(offset, size)| {
            data[offset..offset + size]
                .chunks_exact(24)
                .enumerate()
                .map(move |(index, relocation)| {
                    (
                        u64::from_le_bytes(relocation[0..8].try_into().unwrap()),
                        (u64::from_le_bytes(relocation[8..16].try_into().unwrap()) & 0xffff_ffff)
                            as u32,
                        i64::from_le_bytes(relocation[16..24].try_into().unwrap()),
                        offset + index * 24,
                    )
                })
        })
        .collect()
}

#[test]
fn aarch64_dynamic_fixture_applies_relative_and_import_relocations() {
    let (path, data) = aarch64_dyn_fixture();
    assert_eq!(elf64_machine(&data).unwrap(), EM_AARCH64);
    let binary = LoadedBinary::from_file(&path).expect("load AArch64 fixture");
    assert!(
        binary
            .inner()
            .iat_symbols
            .values()
            .any(|name| name == "puts")
    );

    let mut state = MachineState::new();
    let image = crate::os::linux::image_info::load_elf_image(
        &mut state,
        &binary,
        &crate::os::linux::image_info::ProcessArgs::default(),
    )
    .expect("map AArch64 image and apply HLE relocations");
    assert_eq!(image.dynlink.mode, DynlinkMode::HleGot);
    assert!(image.dynlink.loaded_libs.is_empty());

    let bias = image.load_addr.wrapping_sub(binary.inner().image_base);
    let entries = relocation_entries(&data);
    let (relative_slot, relative_addend) = entries
        .iter()
        .find(|(_, kind, _, _)| *kind == R_AARCH64_RELATIVE)
        .map(|(slot, _, addend, _)| (*slot, *addend))
        .expect("fixture contains R_AARCH64_RELATIVE");
    let relocated = state
        .read_space(state.ram_space(), relative_slot.wrapping_add(bias), 8)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(relocated.try_into().unwrap()),
        (relative_addend as u64).wrapping_add(bias)
    );

    let sentinel = 0x0000_0000_0042_4242u64;
    let stats = apply_rela_aarch64(&mut state, &data, bias, |name| {
        (name == "puts").then_some(sentinel)
    })
    .expect("apply supported AArch64 relocations");
    assert_eq!(stats.relative, 1);
    assert_eq!(stats.jump_slot, 1);
    assert_eq!(stats.unresolved, 0);
    let jump_slot = entries
        .iter()
        .find(|(_, kind, _, _)| *kind == R_AARCH64_JUMP_SLOT)
        .map(|(slot, _, _, _)| *slot)
        .expect("fixture contains R_AARCH64_JUMP_SLOT");
    let imported = state
        .read_space(state.ram_space(), jump_slot.wrapping_add(bias), 8)
        .unwrap();
    assert_eq!(u64::from_le_bytes(imported.try_into().unwrap()), sentinel);
}

#[test]
fn unsupported_aarch64_relocation_leaves_prior_slots_unchanged() {
    let (_, mut data) = aarch64_dyn_fixture();
    let entries = relocation_entries(&data);
    let relative_slot = entries
        .iter()
        .find(|(_, kind, _, _)| *kind == R_AARCH64_RELATIVE)
        .map(|(slot, _, _, _)| *slot)
        .unwrap();
    let jump = entries
        .iter()
        .find(|(_, kind, _, _)| *kind == R_AARCH64_JUMP_SLOT)
        .unwrap();
    let jump_slot = jump.0;
    let jump_info_offset = jump.3 + 8;
    let old_info = u64::from_le_bytes(
        data[jump_info_offset..jump_info_offset + 8]
            .try_into()
            .unwrap(),
    );
    let unknown_info = (old_info & !0xffff_ffff) | 0x7fff;
    data[jump_info_offset..jump_info_offset + 8].copy_from_slice(&unknown_info.to_le_bytes());

    let mut state = MachineState::new();
    state
        .page_map
        .map_region(0x20_000, 0x12_000, prot::RW, true);
    let before_relative = 0x1111_2222_3333_4444u64;
    let before_jump = 0x5555_6666_7777_8888u64;
    state
        .write_ram_unwatched(relative_slot, &before_relative.to_le_bytes())
        .unwrap();
    state
        .write_ram_unwatched(jump_slot, &before_jump.to_le_bytes())
        .unwrap();

    let error = apply_rela_aarch64(&mut state, &data, 0, |_| None)
        .expect_err("unknown relocation must fail");
    assert!(format!("{error:#}").contains("unsupported AArch64 ELF relocation type"));
    let relative = state
        .read_space(state.ram_space(), relative_slot, 8)
        .unwrap();
    let jump = state.read_space(state.ram_space(), jump_slot, 8).unwrap();
    assert_eq!(
        u64::from_le_bytes(relative.try_into().unwrap()),
        before_relative
    );
    assert_eq!(u64::from_le_bytes(jump.try_into().unwrap()), before_jump);
}

#[test]
fn interpreter_architecture_is_checked_before_mapping_segments() {
    let (path, _) = aarch64_dyn_fixture();
    let mut state = MachineState::new();
    let error = map_interpreter(&mut state, &path, DEFAULT_INTERP_BASE, EM_X86_64)
        .expect_err("AArch64 image cannot be mapped as an x86-64 interpreter");
    assert!(format!("{error:#}").contains("interpreter architecture mismatch"));
    assert!(state.page_map.mappings().is_empty());
}

#[test]
fn x86_relocator_rejects_aarch64_elf_before_writing() {
    let (_, data) = aarch64_dyn_fixture();
    let mut state = MachineState::new();
    let error = apply_rela_x86_64(&mut state, &data, 0, |_| Some(0x1234))
        .expect_err("x86-64 relocation path must reject AArch64 ELF");
    assert!(format!("{error:#}").contains("expected 62"));
    assert!(state.page_map.mappings().is_empty());
}

#[test]
fn stripped_elf_applies_relocations_via_pt_dynamic() {
    let path = dyn_puts_fixture();
    let mut data = std::fs::read(&path).unwrap();
    // Strip section headers: e_shoff = 0, e_shentsize = 0, e_shnum = 0.
    data[40..48].fill(0);
    data[58..60].fill(0);
    data[60..62].fill(0);

    let binary = LoadedBinary::from_file(&path).unwrap();
    let mut state = MachineState::new();
    let info = crate::os::linux::image_info::load_elf_image(
        &mut state,
        &binary,
        &crate::os::linux::image_info::ProcessArgs::default(),
    )
    .unwrap();

    let mut resolved = 0u64;
    let stats = apply_rela_x86_64(&mut state, &data, info.load_addr, |name| {
        if name == "puts" || name == "__libc_start_main" {
            resolved += 1;
            Some(0xFFFFFFF1_00000000 + resolved * 8)
        } else {
            Some(0)
        }
    })
    .expect("apply_rela on stripped binary");

    assert!(
        stats.jump_slot >= 1 || stats.glob_dat >= 1,
        "expected JUMP_SLOT/GLOB_DAT applies on stripped binary: {stats:?}"
    );
}

#[test]
fn stripped_elf_collects_global_symbols_via_pt_dynamic() {
    let mut elf = vec![0u8; 0x1000];
    // ELF header
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2; // ELF64
    elf[5] = 1; // LE
    elf[6] = 1; // version
    elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
    // Section headers are stripped: shoff = 0, shentsize = 0, shnum = 0

    // PT_LOAD
    let ph0 = 64;
    elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes());
    elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
    elf[ph0 + 16..ph0 + 24].copy_from_slice(&0u64.to_le_bytes());
    elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());

    // PT_DYNAMIC
    let ph1 = 64 + 56;
    let dyn_off = 0x100usize;
    let dyn_sz = 6 * 16u64;
    elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
    elf[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    elf[ph1 + 16..ph1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
    elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

    let tags: [(i64, u64); 6] = [
        (DT_SYMTAB, 0x200),
        (DT_SYMENT, 24),
        (DT_STRTAB, 0x300),
        (DT_STRSZ, 32),
        (DT_HASH, 0x400),
        (DT_NULL, 0),
    ];
    for (i, (tag, val)) in tags.iter().enumerate() {
        let off = dyn_off + i * 16;
        elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // DT_HASH at 0x400: nbucket = 1, nchain = 2
    elf[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
    elf[0x404..0x408].copy_from_slice(&2u32.to_le_bytes());

    // DT_STRTAB at 0x300: \0my_func\0
    elf[0x300..0x309].copy_from_slice(b"\0my_func\0");

    // DT_SYMTAB at 0x200
    // Symbol 1 at 0x200 + 24
    let sym1 = 0x200 + 24;
    elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name = 1 ("my_func")
    elf[sym1 + 4] = (STB_GLOBAL << 4) | STT_FUNC;
    elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = 1
    elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // st_value = 0x1000

    let symbols = collect_global_symbols(&elf, 0x40000);
    assert_eq!(
        symbols.get("my_func"),
        Some(&0x41000),
        "expected my_func resolved on stripped shared library, got {symbols:?}"
    );
}

#[test]
fn et_dyn_low_base_addressing_and_r_x86_64_64_r_sym_zero() {
    let mut elf = vec![0u8; 0x1000];
    // ELF header
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2; // ELF64
    elf[5] = 1; // LE
    elf[6] = 1; // version
    elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
    // Section headers are stripped: shoff = 0, shentsize = 0, shnum = 0

    // Program header 0: PT_LOAD
    let ph0 = 64;
    elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
    elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[ph0 + 16..ph0 + 24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
    elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
    elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x100_000u64.to_le_bytes()); // p_memsz

    // Program header 1: PT_DYNAMIC
    let ph1 = 64 + 56;
    let dyn_off = 0x200u64;
    let dyn_sz = 4 * 16u64; // 4 entries: DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL
    elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
    elf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
    elf[ph1 + 16..ph1 + 24].copy_from_slice(&dyn_off.to_le_bytes()); // vaddr == offset
    elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
    elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

    // PT_DYNAMIC entries at dyn_off
    let rela_off = 0x300u64;
    let rela_sz = 2 * 24u64; // 2 relocations
    let mut doff = dyn_off as usize;
    // DT_RELA
    elf[doff..doff + 8].copy_from_slice(&DT_RELA.to_le_bytes());
    elf[doff + 8..doff + 16].copy_from_slice(&rela_off.to_le_bytes());
    doff += 16;
    // DT_RELASZ
    elf[doff..doff + 8].copy_from_slice(&DT_RELASZ.to_le_bytes());
    elf[doff + 8..doff + 16].copy_from_slice(&rela_sz.to_le_bytes());
    doff += 16;
    // DT_RELAENT
    elf[doff..doff + 8].copy_from_slice(&DT_RELAENT.to_le_bytes());
    elf[doff + 8..doff + 16].copy_from_slice(&24u64.to_le_bytes());
    doff += 16;
    // DT_NULL
    elf[doff..doff + 8].copy_from_slice(&DT_NULL.to_le_bytes());
    elf[doff + 8..doff + 16].copy_from_slice(&0u64.to_le_bytes());

    // RELA records at rela_off
    let mut roff = rela_off as usize;
    // Entry 0: R_X86_64_RELATIVE at r_offset = 0x20000, addend = 0x50
    // Notice r_offset (0x20000) >= load_bias (0x10000)!
    elf[roff..roff + 8].copy_from_slice(&0x20000u64.to_le_bytes());
    elf[roff + 8..roff + 16].copy_from_slice(&(R_X86_64_RELATIVE as u64).to_le_bytes());
    elf[roff + 16..roff + 24].copy_from_slice(&0x50i64.to_le_bytes());
    roff += 24;
    // Entry 1: R_X86_64_64 at r_offset = 0x20008, r_sym = 0, addend = 0x100
    elf[roff..roff + 8].copy_from_slice(&0x20008u64.to_le_bytes());
    elf[roff + 8..roff + 16].copy_from_slice(&(R_X86_64_64 as u64).to_le_bytes()); // r_sym = 0
    elf[roff + 16..roff + 24].copy_from_slice(&0x100i64.to_le_bytes());

    let mut state = MachineState::new();
    let load_bias = 0x10000u64;
    // Map region at slot addresses: load_bias + r_offset = 0x10000 + 0x20000 = 0x30000
    state.page_map.map_region(0x30000, 0x2000, prot::RW, true);

    let stats = apply_rela_x86_64(&mut state, &elf, load_bias, |_| None)
        .expect("apply relocations on synthetic ET_DYN");
    assert_eq!(stats.relative, 1);
    assert_eq!(stats.absolute, 1);

    // Verify slot 0x30000 received load_bias + 0x50 = 0x10050
    let bytes0 = state.read_space(state.ram_space(), 0x30000, 8).unwrap();
    assert_eq!(u64::from_le_bytes(bytes0.try_into().unwrap()), 0x10050);

    // Verify slot 0x30008 received load_bias + 0x100 = 0x10100
    let bytes1 = state.read_space(state.ram_space(), 0x30008, 8).unwrap();
    assert_eq!(u64::from_le_bytes(bytes1.try_into().unwrap()), 0x10100);
}

#[test]
fn apply_rela_et_exec_does_not_bias_with_nonzero_arg_and_gnu_hash_checked() {
    // Non-PIE ET_EXEC image at fixed virtual address 0x400000 with non-zero load_bias arg:
    // R_X86_64_RELATIVE / defined symbols must NOT receive the bias again, and
    // malformed GNU hash tables near usize::MAX must not overflow.
    let mut elf = vec![0u8; 0x500];
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2; // ELF64
    elf[5] = 1; // LE
    elf[6] = 1;
    elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    // PT_LOAD covering 0x400000..0x401000 at offset 0
    let ph0 = 64;
    elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes());
    elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
    elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x500u64.to_le_bytes());
    elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());

    // PT_DYNAMIC
    let ph1 = 64 + 56;
    let dyn_off = 0x100u64;
    let dyn_sz = 9 * 16u64;
    elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
    elf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
    elf[ph1 + 16..ph1 + 24].copy_from_slice(&(0x400000u64 + dyn_off).to_le_bytes());
    elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
    elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

    let rela_off = 0x200u64;
    let symtab_off = 0x260u64;
    let strtab_off = 0x2c0u64;
    let gnuhash_off = 0x300u64;
    let entries = [
        (DT_RELA, 0x400000 + rela_off),
        (DT_RELASZ, 48),
        (DT_RELAENT, 24),
        (DT_SYMTAB, 0x400000 + symtab_off),
        (DT_SYMENT, 24),
        (DT_STRTAB, 0x400000 + strtab_off),
        (DT_STRSZ, 16),
        (DT_GNU_HASH, 0x400000 + gnuhash_off),
        (DT_NULL, 0),
    ];
    for (i, &(tag, val)) in entries.iter().enumerate() {
        let off = dyn_off as usize + i * 16;
        elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // strtab: "\0local_fn\0"
    elf[strtab_off as usize..strtab_off as usize + 10].copy_from_slice(b"\0local_fn\0");
    // sym 1 at symtab + 24: st_name=1, st_info=GLOBAL(0x10), st_shndx=1, st_value=0x400777
    let sym1 = symtab_off as usize + 24;
    elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sym1 + 4] = 0x10;
    elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes());
    elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x400777u64.to_le_bytes());

    // RELA 0: R_X86_64_RELATIVE at 0x400900 addend=0x400888
    let r0 = rela_off as usize;
    elf[r0..r0 + 8].copy_from_slice(&0x400900u64.to_le_bytes());
    elf[r0 + 8..r0 + 16].copy_from_slice(&(R_X86_64_RELATIVE as u64).to_le_bytes());
    elf[r0 + 16..r0 + 24].copy_from_slice(&0x400888i64.to_le_bytes());
    // RELA 1: R_X86_64_GLOB_DAT referencing defined sym 1 at 0x400908
    let r1 = r0 + 24;
    elf[r1..r1 + 8].copy_from_slice(&0x400908u64.to_le_bytes());
    elf[r1 + 8..r1 + 16].copy_from_slice(&((1u64 << 32) | R_X86_64_GLOB_DAT as u64).to_le_bytes());
    elf[r1 + 16..r1 + 24].copy_from_slice(&0i64.to_le_bytes());

    // Malformed GNU_HASH: bucket holds 0xffffffff so chain_idx + 1 would wrap in 32/64-bit math.
    let gh = gnuhash_off as usize;
    elf[gh..gh + 4].copy_from_slice(&1u32.to_le_bytes()); // nbuckets
    elf[gh + 4..gh + 8].copy_from_slice(&1u32.to_le_bytes()); // symoffset
    elf[gh + 8..gh + 12].copy_from_slice(&1u32.to_le_bytes()); // bloom_size
    elf[gh + 12..gh + 16].copy_from_slice(&1u32.to_le_bytes()); // bloom_shift
    // bucket[0] at gh + 16 + 8 = gh + 24
    elf[gh + 24..gh + 28].copy_from_slice(&u32::MAX.to_le_bytes());

    let mut state = MachineState::new();
    state.page_map.map_region(0x400000, 0x1000, prot::RW, true);

    let stats = apply_rela_x86_64(&mut state, &elf, 0x400000, |_| None)
        .expect("ET_EXEC relocation with bogus GNU_HASH must not fail or double-bias");
    assert_eq!(stats.relative, 1);
    assert_eq!(stats.glob_dat, 1);

    let rel_val = u64::from_le_bytes(
        state
            .read_space(state.ram_space(), 0x400900, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let glob_val = u64::from_le_bytes(
        state
            .read_space(state.ram_space(), 0x400908, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(rel_val, 0x400888);
    assert_eq!(glob_val, 0x400777);
}

#[test]
fn empty_gnu_hash_does_not_truncate_dynsym_to_symoffset() {
    // ELF64 image with an empty `.gnu.hash` (nbuckets=1, symoffset=1,
    // bucket[0]=0) and a R_X86_64_GLOB_DAT referencing symbol 1.
    // `symoffset` is only a lower bound when no bucket is populated.
    let mut elf = vec![0u8; 0x500];
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2; // ELF64
    elf[5] = 1; // LE
    elf[6] = 1;
    elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let ph0 = 64;
    elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes());
    elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x500u64.to_le_bytes());
    elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());

    let ph1 = 64 + 56;
    let dyn_off = 0x100u64;
    let dyn_sz = 9 * 16u64;
    elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
    elf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
    elf[ph1 + 16..ph1 + 24].copy_from_slice(&(0x400000u64 + dyn_off).to_le_bytes());
    elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
    elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

    let rela_off = 0x200u64;
    let symtab_off = 0x260u64;
    let strtab_off = 0x2c0u64;
    let gnuhash_off = 0x300u64;
    let entries = [
        (DT_RELA, 0x400000 + rela_off),
        (DT_RELASZ, 24),
        (DT_RELAENT, 24),
        (DT_SYMTAB, 0x400000 + symtab_off),
        (DT_SYMENT, 24),
        (DT_STRTAB, 0x400000 + strtab_off),
        (DT_STRSZ, 16),
        (DT_GNU_HASH, 0x400000 + gnuhash_off),
        (DT_NULL, 0),
    ];
    for (i, &(tag, val)) in entries.iter().enumerate() {
        let off = dyn_off as usize + i * 16;
        elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    elf[strtab_off as usize..strtab_off as usize + 10].copy_from_slice(b"\0local_fn\0");
    let sym1 = symtab_off as usize + 24;
    elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sym1 + 4] = 0x10;
    elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes());
    elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x400777u64.to_le_bytes());

    let r0 = rela_off as usize;
    elf[r0..r0 + 8].copy_from_slice(&0x400908u64.to_le_bytes());
    elf[r0 + 8..r0 + 16].copy_from_slice(&((1u64 << 32) | R_X86_64_GLOB_DAT as u64).to_le_bytes());

    // Empty GNU_HASH: bucket[0] = 0, symoffset = 1.
    let gh = gnuhash_off as usize;
    elf[gh..gh + 4].copy_from_slice(&1u32.to_le_bytes()); // nbuckets
    elf[gh + 4..gh + 8].copy_from_slice(&1u32.to_le_bytes()); // symoffset
    elf[gh + 8..gh + 12].copy_from_slice(&1u32.to_le_bytes()); // bloom_size
    elf[gh + 12..gh + 16].copy_from_slice(&1u32.to_le_bytes()); // bloom_shift

    let mut state = MachineState::new();
    state.page_map.map_region(0x400000, 0x1000, prot::RW, true);

    let stats = super::reloc::apply_rela_x86_64_strict_with_copy_scope(
        &mut state,
        &elf,
        0x400000,
        "<main>",
        |_| false,
        |_| None,
        |_| None,
    )
    .expect("empty GNU_HASH must not cap symbol_count at symoffset");
    assert_eq!(stats.glob_dat, 1);
    let glob_val = u64::from_le_bytes(
        state
            .read_space(state.ram_space(), 0x400908, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(glob_val, 0x400777);
}

fn arm_dyn_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fission-loader/fixtures/arm_dyn_plt_arm.elf")
}

#[test]
fn elf32_arm_dynamic_fixture_parses_and_uses_hle_got() {
    let path = arm_dyn_fixture();
    let bytes = std::fs::read(&path).expect("read ARM dynamic fixture");
    assert_eq!(elf32_machine(&bytes).unwrap(), EM_ARM);
    let tables = elf32_dynamic_tables(&bytes).expect("ELF32 dynamic tables");
    assert!(
        tables.rel_ranges.len() >= 2 && tables.rela_ranges.is_empty(),
        "expected .rel.dyn and .rel.plt ranges: {tables:?}"
    );
    assert!(tables.symtab_offset.is_some());
    assert!(tables.strtab.is_some());

    let binary = LoadedBinary::from_file(&path).expect("load ARM dynamic fixture");
    assert!(
        binary
            .inner()
            .iat_symbols
            .values()
            .any(|name| name == "puts"),
        "ARM fixture must expose imported puts"
    );
    let mut state = MachineState::new();
    let image = crate::os::linux::image_info::load_elf_image(
        &mut state,
        &binary,
        &crate::os::linux::image_info::ProcessArgs::default(),
    )
    .expect("load ELF32 ARM dynamic image");
    assert_eq!(image.dynlink.mode, DynlinkMode::HleGot);
    assert_eq!(
        image.dynlink.interp_path.as_deref(),
        Some("/lib/ld-musl-armhf.so.1")
    );
    assert!(
        image
            .dynlink
            .hle_modeled_libs
            .iter()
            .any(|name| name == "libc.so")
    );
}

#[test]
fn elf32_rel_relocations_apply_relative_imports_and_leave_unresolved_slots() {
    let bytes = std::fs::read(arm_dyn_fixture()).expect("read ARM dynamic fixture");
    let tables = elf32_dynamic_tables(&bytes).unwrap();
    let first_rel = |kind: u32| -> (u32, u32) {
        tables
            .rel_ranges
            .iter()
            .flat_map(|&(off, size)| bytes[off..off + size].chunks_exact(8))
            .map(|r| {
                (
                    u32::from_le_bytes(r[0..4].try_into().unwrap()),
                    u32::from_le_bytes(r[4..8].try_into().unwrap()),
                )
            })
            .find(|&(_, info)| info & 0xff == kind)
            .expect("relocation kind present")
    };
    let (relative_off, _) = first_rel(R_ARM_RELATIVE);
    let jump_slots: Vec<(u32, u32)> = tables
        .rel_ranges
        .iter()
        .flat_map(|&(off, size)| bytes[off..off + size].chunks_exact(8))
        .map(|r| {
            (
                u32::from_le_bytes(r[0..4].try_into().unwrap()),
                u32::from_le_bytes(r[4..8].try_into().unwrap()),
            )
        })
        .filter(|&(_, info)| info & 0xff == R_ARM_JUMP_SLOT)
        .collect();
    let (jump_off, jump_info) = *jump_slots.first().expect("first JUMP_SLOT");
    let (unresolved_off, unresolved_info) =
        *jump_slots.get(1).expect("second JUMP_SLOT is unresolved");
    let bias = 0x1000_0000u64;
    let mut state = MachineState::new();
    state
        .page_map
        .map_region(bias + 0x1000, 0x3000, prot::RW, true);
    state
        .write_space(
            state.ram_space(),
            bias + u64::from(relative_off),
            &0x670u32.to_le_bytes(),
        )
        .unwrap();
    // Unresolved import slot keeps its original word; the resolved one gets
    // the symbol target for the exact GOT slot.
    state
        .write_space(
            state.ram_space(),
            bias + u64::from(unresolved_off),
            &0xdead_beefu32.to_le_bytes(),
        )
        .unwrap();
    state
        .write_space(
            state.ram_space(),
            bias + u64::from(unresolved_off),
            &0xdead_beefu32.to_le_bytes(),
        )
        .unwrap();

    let symbol_name = |info: u32| {
        let entry = tables.symtab_offset.unwrap() + ((info >> 8) as usize) * 16;
        let name_off = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap()) as usize;
        let str_off = tables.strtab.unwrap().0 + name_off;
        let tail = &bytes[str_off..];
        let end = tail.iter().position(|&b| b == 0).unwrap();
        String::from_utf8_lossy(&tail[..end]).into_owned()
    };
    let jump_name = symbol_name(jump_info);
    assert_ne!(jump_name, symbol_name(unresolved_info));
    let stats = apply_relocations_elf32(&mut state, &bytes, bias, |name| {
        (name == jump_name).then_some(0x7fff_1234)
    })
    .expect("apply ELF32 REL");
    assert!(stats.relative >= 1);
    assert!(stats.jump_slot >= 1);
    let rel = state
        .read_space(state.ram_space(), bias + u64::from(relative_off), 4)
        .unwrap();
    assert_eq!(u32::from_le_bytes(rel.try_into().unwrap()), 0x1000_0670);
    let jump = state
        .read_space(state.ram_space(), bias + u64::from(jump_off), 4)
        .unwrap();
    assert_eq!(u32::from_le_bytes(jump.try_into().unwrap()), 0x7fff_1234);
    let unresolved = state
        .read_space(state.ram_space(), bias + u64::from(unresolved_off), 4)
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(unresolved.try_into().unwrap()),
        0xdead_beef
    );
    // First entry of .rel.plt is `puts`, resolved above; check at least one
    // other unresolved symbol remains for patch_imports.
    assert!(stats.unresolved >= 1);
}

const R_ARM_RELATIVE: u32 = 23;
const R_ARM_JUMP_SLOT: u32 = 22;

fn make_minimal_elf64_dynamic(
    machine: u16,
    rel_type: u32,
    abs_type: u32,
    jump_type: u32,
    extra_rel_type: Option<u32>,
) -> Vec<u8> {
    use super::options::{EM_LOONGARCH, EM_RISCV, PT_DYNAMIC, PT_LOAD};
    let _ = (EM_LOONGARCH, EM_RISCV);
    let base = 0x10_0000u64;
    let mut img = vec![0u8; 0x1000];
    // ELF64 header
    img[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&machine.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // PT_LOAD covering the whole file at `base`
    let ph0 = 64;
    img[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes());
    img[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
    img[ph0 + 16..ph0 + 24].copy_from_slice(&base.to_le_bytes());
    img[ph0 + 24..ph0 + 32].copy_from_slice(&base.to_le_bytes());
    img[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    img[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());

    // PT_DYNAMIC at 0x200
    let dyn_off = 0x200usize;
    let dyn_size = 10 * 16usize;
    let ph1 = 64 + 56;
    img[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    img[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    img[ph1 + 16..ph1 + 24].copy_from_slice(&(base + dyn_off as u64).to_le_bytes());
    img[ph1 + 32..ph1 + 40].copy_from_slice(&(dyn_size as u64).to_le_bytes());
    img[ph1 + 40..ph1 + 48].copy_from_slice(&(dyn_size as u64).to_le_bytes());

    // .strtab at 0x300: "\0helper\0ext\0"
    let strtab_off = 0x300usize;
    let strtab = b"\0helper\0ext\0";
    img[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);

    // .symtab at 0x340: [0]=UNDEF, [1]=helper, [2]=ext
    let symtab_off = 0x340usize;
    // sym 1: helper
    let s1 = symtab_off + 24;
    img[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    // sym 2: ext
    let s2 = symtab_off + 48;
    img[s2..s2 + 4].copy_from_slice(&8u32.to_le_bytes());

    // .rela at 0x400: RELATIVE, ABS64(helper), JUMP_SLOT(ext), optional unsupported
    let rela_off = 0x400usize;
    let mut rela_count = 3usize;
    let write_rela = |buf: &mut [u8], idx: usize, off: u64, sym: u32, rtype: u32, addend: i64| {
        let at = rela_off + idx * 24;
        buf[at..at + 8].copy_from_slice(&off.to_le_bytes());
        buf[at + 8..at + 16]
            .copy_from_slice(&((u64::from(sym) << 32) | u64::from(rtype)).to_le_bytes());
        buf[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
    };
    write_rela(&mut img, 0, base + 0x500, 0, rel_type, 0x123);
    write_rela(&mut img, 1, base + 0x508, 1, abs_type, 4);
    write_rela(&mut img, 2, base + 0x510, 2, jump_type, 0);
    if let Some(bad) = extra_rel_type {
        write_rela(&mut img, 3, base + 0x518, 0, bad, 0);
        rela_count = 4;
    }

    // Dynamic entries
    let dyn_entries: &[(i64, u64)] = &[
        (super::prepare::DT_STRTAB, base + strtab_off as u64),
        (super::prepare::DT_STRSZ, strtab.len() as u64),
        (super::reloc::DT_SYMTAB, base + symtab_off as u64),
        (super::reloc::DT_SYMENT, 24),
        (super::reloc::DT_HASH, base + 0x3a0), // unused placeholder; sym_count inferred via DT_HASH
        (super::reloc::DT_RELA, base + rela_off as u64),
        (super::reloc::DT_RELASZ, (rela_count * 24) as u64),
        (super::reloc::DT_RELAENT, 24),
        (super::prepare::DT_NULL, 0),
    ];
    // DT_HASH: nbucket=1, nchain=3
    img[0x3a0..0x3a4].copy_from_slice(&1u32.to_le_bytes());
    img[0x3a4..0x3a8].copy_from_slice(&3u32.to_le_bytes());
    for (i, &(tag, val)) in dyn_entries.iter().enumerate() {
        let at = dyn_off + i * 16;
        img[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        img[at + 8..at + 16].copy_from_slice(&val.to_le_bytes());
    }
    img
}

#[test]
fn riscv64_and_loongarch64_hle_relocators_apply_reject_and_rollback() {
    use super::elf_tables::{apply_rela_loongarch64, apply_rela_riscv64};
    use super::options::{EM_LOONGARCH, EM_RISCV};
    use super::reloc::{
        R_LARCH_64, R_LARCH_JUMP_SLOT, R_LARCH_RELATIVE, R_RISCV_64, R_RISCV_JUMP_SLOT,
        R_RISCV_RELATIVE,
    };

    let cases: &[(
        &str,
        u16,
        u16,
        u32,
        u32,
        u32,
        fn(
            &mut MachineState,
            &[u8],
            u64,
            fn(&str) -> Option<u64>,
        ) -> anyhow::Result<super::reloc::RelaApplyStats>,
    )] = &[
        (
            "riscv64",
            EM_RISCV,
            EM_LOONGARCH,
            R_RISCV_RELATIVE,
            R_RISCV_64,
            R_RISCV_JUMP_SLOT,
            apply_rela_riscv64,
        ),
        (
            "loongarch64",
            EM_LOONGARCH,
            EM_RISCV,
            R_LARCH_RELATIVE,
            R_LARCH_64,
            R_LARCH_JUMP_SLOT,
            apply_rela_loongarch64,
        ),
    ];

    fn resolver(name: &str) -> Option<u64> {
        (name == "helper").then_some(0x20_0000)
    }

    for &(label, machine, wrong_machine, rel_t, abs_t, jump_t, apply_fn) in cases {
        let elf = make_minimal_elf64_dynamic(machine, rel_t, abs_t, jump_t, None);
        let bias = 0x10_0000u64;
        let mut state = MachineState::new();
        let stats = apply_fn(&mut state, &elf, bias, resolver)
            .unwrap_or_else(|e| panic!("{label} apply failed: {e}"));
        assert_eq!(stats.relative, 1, "{label}");
        assert_eq!(stats.absolute, 1, "{label}");
        assert_eq!(stats.unresolved, 1, "{label}");
        let rel_val = u64::from_le_bytes(
            state
                .read_space(state.ram_space(), bias + 0x10_0500, 8)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(rel_val, bias + 0x123, "{label} RELATIVE");
        let abs_val = u64::from_le_bytes(
            state
                .read_space(state.ram_space(), bias + 0x10_0508, 8)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(abs_val, 0x20_0004, "{label} ABS64");

        // Wrong machine is rejected before writing.
        let wrong_elf = make_minimal_elf64_dynamic(wrong_machine, rel_t, abs_t, jump_t, None);
        let mut clean = MachineState::new();
        assert!(apply_fn(&mut clean, &wrong_elf, bias, resolver).is_err());

        // Unsupported relocation rolls back prior slots.
        let bad_elf = make_minimal_elf64_dynamic(machine, rel_t, abs_t, jump_t, Some(9999));
        let mut staged = MachineState::new();
        staged
            .write_space(
                staged.ram_space(),
                bias + 0x10_0500,
                &0xdead_beefu64.to_le_bytes(),
            )
            .unwrap();
        assert!(apply_fn(&mut staged, &bad_elf, bias, resolver).is_err());
        let untouched = u64::from_le_bytes(
            staged
                .read_space(staged.ram_space(), bias + 0x10_0500, 8)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(untouched, 0xdead_beef, "{label} rollback");
    }
}

#[test]
fn x86_64_copy_relocation_copies_bytes_from_dependency_and_defers_for_hle() {
    use super::reloc::{R_X86_64_COPY, apply_rela_x86_64_strict_with_copy_scope};

    let mut elf = vec![0u8; 0x600];
    // Minimal ELF64 ET_EXEC x86-64 with PT_DYNAMIC at 0x100.
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    let dyn_off = 0x100u64;
    let symtab_off = 0x200u64;
    let strtab_off = 0x300u64;
    let rela_off = 0x380u64;

    // PT_LOAD covering 0x0..0x600 so dynamic tables are file-backed.
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[96..104].copy_from_slice(&0x600u64.to_le_bytes());
    elf[104..112].copy_from_slice(&0x600u64.to_le_bytes());

    // PT_DYNAMIC header covering 0x100..0x200.
    let pd = 64 + 56;
    elf[pd..pd + 4].copy_from_slice(&2u32.to_le_bytes());
    elf[pd + 8..pd + 16].copy_from_slice(&dyn_off.to_le_bytes());
    elf[pd + 16..pd + 24].copy_from_slice(&dyn_off.to_le_bytes());
    elf[pd + 32..pd + 40].copy_from_slice(&0x100u64.to_le_bytes());
    elf[pd + 40..pd + 48].copy_from_slice(&0x100u64.to_le_bytes());

    let entries = [
        (DT_SYMTAB, symtab_off),
        (DT_SYMENT, 24),
        (DT_STRTAB, strtab_off),
        (DT_STRSZ, 16),
        (DT_RELA, rela_off),
        (DT_RELASZ, 24),
        (DT_RELAENT, 24),
        (DT_NULL, 0),
    ];
    for (i, &(tag, val)) in entries.iter().enumerate() {
        let off = dyn_off as usize + i * 16;
        elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // strtab: "\0stdout\0"
    elf[strtab_off as usize..strtab_off as usize + 8].copy_from_slice(b"\0stdout\0");
    // sym 1: st_name=1, GLOBAL|OBJECT, shndx=1 (defined in <main> BSS), st_value=0x404000, st_size=8
    let sym1 = symtab_off as usize + 24;
    elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sym1 + 4] = 0x11;
    elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes());
    elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x404000u64.to_le_bytes());
    elf[sym1 + 16..sym1 + 24].copy_from_slice(&8u64.to_le_bytes());

    // R_X86_64_COPY at slot 0x404000 referencing sym 1.
    let r0 = rela_off as usize;
    elf[r0..r0 + 8].copy_from_slice(&0x404000u64.to_le_bytes());
    elf[r0 + 8..r0 + 16].copy_from_slice(&((1u64 << 32) | R_X86_64_COPY as u64).to_le_bytes());
    elf[r0 + 16..r0 + 24].copy_from_slice(&0i64.to_le_bytes());

    // Case 1: dependency defines `stdout` at 0x7f00_0100 with value 0x1122334455667788.
    let mut state = MachineState::new();
    state.page_map.map_region(0x404000, 0x1000, prot::RW, true);
    state
        .page_map
        .map_region(0x7f00_0000, 0x1000, prot::RW, true);
    let expected = 0x1122_3344_5566_7788u64;
    state
        .write_ram_unwatched(0x7f00_0100, &expected.to_le_bytes())
        .unwrap();

    // Even when `resolve` returns `<main>`'s own BSS slot, `resolve_copy_source`
    // supplies the dependency's object and copies its bytes.
    let stats = apply_rela_x86_64_strict_with_copy_scope(
        &mut state,
        &elf,
        0,
        "<main>",
        |_| false,
        |name| (name == "stdout").then_some(0x404000),
        |name| (name == "stdout").then_some(0x7f00_0100),
    )
    .expect("R_X86_64_COPY should succeed");
    assert_eq!(stats.absolute, 1);
    let copied = u64::from_le_bytes(
        state
            .read_space(state.ram_space(), 0x404000, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(copied, expected);

    // Case 2: without a loaded dependency, a required COPY relocation fails
    // strict closure even if `allow_hle_slot` matches (data copies have no GOT
    // trampoline), letting callers fall back cleanly to HleGot.
    let mut hle_state = MachineState::new();
    hle_state
        .page_map
        .map_region(0x404000, 0x1000, prot::RW, true);
    let err = apply_rela_x86_64_strict_with_copy_scope(
        &mut hle_state,
        &elf,
        0,
        "<main>",
        |slot| slot == 0x404000,
        |name| (name == "stdout").then_some(0x404000),
        |_| None,
    )
    .expect_err("unresolved required R_X86_64_COPY must fail strict closure");
    assert!(err.to_string().contains("R_X86_64_COPY"));
}

#[test]
fn is_bound_got_slot_preserves_main_data_section_and_rejects_exec_stub() {
    let data = testdata("x64_needs_prelinked.elf");
    let binary = LoadedBinary::from_bytes(data, "fixture".into()).unwrap();
    let exec_addr = binary
        .inner()
        .sections
        .iter()
        .find(|s| s.is_executable && s.virtual_size > 0)
        .expect("executable section")
        .virtual_address;
    let data_addr = binary
        .inner()
        .sections
        .iter()
        .find(|s| !s.is_executable && s.virtual_address != 0 && s.virtual_size > 0)
        .expect("data section")
        .virtual_address;
    let mut state = MachineState::new();
    state
        .page_map
        .map_region(exec_addr & !0xfff, 0x1000, prot::RX, true);
    state
        .page_map
        .map_region(data_addr & !0xfff, 0x1000, prot::RW, true);

    assert!(
        !super::is_bound_got_slot(&state, &binary, exec_addr),
        "executable main-image address (PLT stub) {exec_addr:#x} must not be treated as bound"
    );
    assert!(
        super::is_bound_got_slot(&state, &binary, data_addr),
        "bound data-section global address {data_addr:#x} must be preserved (mapped={})",
        state.page_map.is_mapped(data_addr)
    );
}
