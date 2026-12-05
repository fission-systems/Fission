//! The interpreter's decoded-block cache.
//!
//! The interpreter used to decode and lift every block each time it ran it.
//! It now keeps the lifted block, so it has to drop that block whenever the
//! bytes it was decoded from can change: a guest store into the page the
//! block came from above all.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE_BASE: u64 = 0x1000_0000;
const STACK_TOP: u64 = 0x2000_0000;

/// x86-64, on one read/write/execute page:
///
/// ```text
/// 00: b8 01 00 00 00              mov eax, 1        ; patched to `mov eax, 2`
/// 05: 83 f9 00                    cmp ecx, 0
/// 08: 75 0e                       jne 18
/// 0a: ff c1                       inc ecx
/// 0c: c7 05 eb ff ff ff 02 00 00 00  mov dword [rip-0x15], 2   ; writes 01
/// 16: eb e8                       jmp 00
/// 18: eb fe                       jmp 18
/// ```
///
/// The block at 00 runs twice. The second time it must run the bytes the
/// first pass stored over its immediate, so EAX ends as 2; a stale cached
/// block leaves it 1.
const SELF_MODIFYING: &[u8] = &[
    0xB8, 0x01, 0x00, 0x00, 0x00, //
    0x83, 0xF9, 0x00, //
    0x75, 0x0E, //
    0xFF, 0xC1, //
    0xC7, 0x05, 0xEB, 0xFF, 0xFF, 0xFF, 0x02, 0x00, 0x00, 0x00, //
    0xEB, 0xE8, //
    0xEB, 0xFE,
];

/// `add eax, 1; sub ecx, 1; jmp 0`: one block, run over and over.
const LOOP: &[u8] = &[0x83, 0xC0, 0x01, 0x83, 0xE9, 0x01, 0xEB, 0xF8];

fn emulator(code: &[u8], max_inst: u64) -> Emulator {
    // Only here to give the frontend a load spec to resolve x86-64 from.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("committed fixture loads");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("an x86-64 frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");

    let mut state = MachineState::new();
    let ram = state.ram_space();
    state
        .page_map
        .map_region(CODE_BASE, 0x1000, prot::VALID | prot::RWX, true);
    state
        .page_map
        .map_region(STACK_TOP - 0x10000, 0x10000, prot::VALID | prot::RW, true);
    state.write_space(ram, CODE_BASE, code).expect("code fits");

    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(max_inst));
    emu.pc = CODE_BASE;
    emu.write_register_u64("RCX", 0).unwrap();
    emu.write_register_u64("RSP", STACK_TOP - 0x2000).unwrap();
    emu
}

#[test]
fn a_store_into_a_cached_block_is_seen_the_next_time_it_runs() {
    // Far more instructions than the program needs, so the last ones
    // spin on `jmp 18` and every block before that runs from the cache,
    // not from the budget tail (which decodes afresh).
    let mut emu = emulator(SELF_MODIFYING, 10_000);
    let _ = emu.run();
    assert_eq!(
        emu.read_register_u64("RCX").unwrap(),
        1,
        "the loop ran once"
    );
    assert_eq!(
        emu.read_register_u64("RAX").unwrap() & 0xFFFF_FFFF,
        2,
        "the second pass ran the patched `mov eax, 2`"
    );
    // The block at 00 went through the cache at all -- it is there again,
    // decoded from the patched bytes -- so the 2 above is the store being
    // seen, not a block that was never cached.
    assert!(emu.block_cache.contains(CODE_BASE), "block 00 is cached");
    assert!(emu.metrics.tbs_cache_hits > 0, "the cache was used");
}

#[test]
fn a_hot_block_is_decoded_once() {
    let mut emu = emulator(LOOP, 30_000);
    emu.write_register_u64("RCX", 1_000_000).unwrap();
    let _ = emu.run();
    assert_eq!(emu.inst_count, 30_000);
    // 10,000 passes through one three-instruction block: all but the first
    // (and the budget's last few, which run a slice) come from the cache.
    assert!(
        emu.metrics.tbs_cache_hits >= 9_990,
        "cache hits {}",
        emu.metrics.tbs_cache_hits
    );
}
