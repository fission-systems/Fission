//! The kernel32/user32 legacy surface (`Local*`/`Global*`, `_lopen`,
//! `GetPrivateProfile*`, `LoadStringA`, `wsprintfA`, `MulDiv`) and what a
//! 32-bit guest's stack looks like after an API nobody modelled.
//!
//! The 32-bit fixtures are built from `fixtures/src/win_x86_legacy_apis.c`.
//! They check `ESP` after every `__stdcall` call themselves, so a handler
//! that returns the right value but pops the wrong number of bytes is caught
//! by the program, not inferred.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::vfs::HostFiles;
use fission_emulator::os::windows::UnmodelledStdcall;
use fission_emulator::os::{BareMetalEnv, WindowsEnv};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const SCRATCH: u64 = 0x3000_0000;

fn emulator_for(fixture: &str) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::windows::loader::load_pe(&mut state, &binary).expect("pe");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(WindowsEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(2_000_000));
    emu.apply_windows_image(info).expect("image");
    emu.state
        .page_map
        .map_region(SCRATCH, 0x4000, prot::RW, true);
    seed_files(&mut emu);
    emu
}

/// The files the 32-bit fixture opens, seeded as any guest file is.
fn seed_files(emu: &mut Emulator) {
    emu.vfs.seed_path("input.bin", b"FIRSTD\0\0".to_vec());
    emu.vfs.seed_path(
        "cfg.ini",
        b"; settings\n[net]\nhost=example\nport = 8080\n".to_vec(),
    );
}

/// What the fixture's exit code means.
fn describe(code: u32) -> String {
    match code {
        100..=199 => format!(
            "ESP was not restored after call #{} (callee popped the wrong number of bytes)",
            code - 100
        ),
        200..=299 => format!("check #{} failed (wrong answer)", code - 200),
        _ => format!("exit code {code}"),
    }
}

// ── The 32-bit program ──────────────────────────────────────────────────────

/// Before the fix `LocalAlloc` was unmodelled, so the stub returned 0 and the
/// 32-bit return path popped 0 bytes for a call that had pushed 8: the program
/// exited with code 101 and `run()` reported success.
#[test]
fn a_32_bit_program_keeps_its_stack_balanced_across_the_legacy_apis() {
    let mut emu = emulator_for("win_x86_legacy_apis.exe");
    assert!(!emu.arch.cc.arg_regs().is_empty() || emu.arch.pointer_size == 4);

    emu.run().expect("run");

    let code = emu
        .exit_code
        .expect("the program did not reach ExitProcess");
    assert_eq!(code, 0, "{}", describe(code));
    assert!(
        emu.metrics.hle_misses.is_empty(),
        "an API the program calls has no handler: {:?}",
        emu.metrics.hle_misses
    );
}

/// An API that has no handler *and* no entry in the stack-cleanup table must
/// stop the run: guessing "pops nothing" is wrong for any API with arguments.
#[test]
fn an_unmodelled_stdcall_api_of_unknown_arity_stops_the_run() {
    let mut emu = emulator_for("win_x86_unknown_stdcall.exe");

    let error = emu
        .run()
        .expect_err("the run must not continue past the call");

    let stop = error
        .downcast_ref::<UnmodelledStdcall>()
        .unwrap_or_else(|| panic!("a different error: {error:#}"));
    assert_eq!(stop.api, "GetLogicalDriveStringsA");
    assert_eq!(
        emu.metrics
            .hle_misses
            .get("GetLogicalDriveStringsA")
            .copied(),
        Some(1),
        "the miss is still counted"
    );
    assert_eq!(emu.exit_code, None, "the program must not have exited");
}

// ── Direct calls (64-bit environment) ───────────────────────────────────────

fn windows_emulator() -> Emulator {
    emulator_for("win_x64_exit.exe")
}

/// Call one API as the dispatcher does and return the return register.
fn call(emu: &mut Emulator, name: &str, args: &[u64]) -> u64 {
    if args.len() > emu.arch.cc.arg_regs().len() {
        let sp = emu.read_register_u64(emu.arch.sp_reg).expect("sp");
        emu.write_register_u64(emu.arch.sp_reg, sp - 0x200)
            .expect("frame");
    }
    let registers = emu.arch.cc.arg_regs().len();
    for (index, value) in args.iter().enumerate() {
        if index < registers {
            let register = emu.arch.cc.arg_regs()[index];
            emu.write_register_u64(register, *value).expect("arg");
        } else {
            let offset = emu.arch.cc.stack_arg_offset(index - registers);
            let sp = emu.read_register_u64(emu.arch.sp_reg).expect("sp");
            let space = emu.state.ram_space();
            emu.state
                .write_space(space, sp + offset, &value.to_le_bytes())
                .expect("stack arg");
        }
    }
    let os = std::mem::replace(&mut emu.os, std::sync::Arc::new(BareMetalEnv::new()));
    os.dispatch_hle(emu, name).expect("dispatch");
    emu.os = os;
    emu.read_register_u64(emu.arch.cc.return_reg())
        .expect("return value")
}

fn plant(emu: &mut Emulator, at: u64, text: &str) -> u64 {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    let space = emu.state.ram_space();
    emu.state.write_space(space, at, &bytes).expect("plant");
    at
}

fn read_c_string(emu: &mut Emulator, at: u64) -> String {
    let space = emu.state.ram_space();
    let mut out = Vec::new();
    for offset in 0..1024 {
        let byte = emu.state.read_space(space, at + offset, 1).expect("read")[0];
        if byte == 0 {
            break;
        }
        out.push(byte);
    }
    String::from_utf8_lossy(&out).into_owned()
}

const NEG1: u64 = 0xFFFF_FFFF;

#[test]
fn muldiv_rounds_to_nearest_half_away_from_zero() {
    let mut emu = windows_emulator();
    let neg = |v: i32| u64::from(v as u32);
    assert_eq!(call(&mut emu, "MulDiv", &[10, 3, 4]), 8, "7.5 -> 8");
    assert_eq!(
        call(&mut emu, "MulDiv", &[neg(-10), 3, 4]),
        neg(-8),
        "-7.5 -> -8"
    );
    assert_eq!(call(&mut emu, "MulDiv", &[10, 3, neg(-4)]), neg(-8));
    assert_eq!(call(&mut emu, "MulDiv", &[7, 1, 4]), 2, "1.75 -> 2");
    assert_eq!(
        call(&mut emu, "MulDiv", &[neg(i32::MAX), 2, 1]),
        NEG1,
        "overflow is -1"
    );
    assert_eq!(
        call(&mut emu, "MulDiv", &[1, 1, 0]),
        NEG1,
        "divide by zero is -1"
    );
    // The product is 64 bits wide: it does not overflow on the way.
    assert_eq!(
        call(&mut emu, "MulDiv", &[neg(i32::MAX), 2, 2]),
        neg(i32::MAX)
    );
}

#[test]
fn local_and_global_blocks_are_zeroed_resized_and_locked() {
    let mut emu = windows_emulator();
    let block = call(&mut emu, "GlobalAlloc", &[0x40, 24]);
    assert_ne!(block, 0);
    assert_eq!(call(&mut emu, "GlobalSize", &[block]), 24);
    assert!(
        (0..24).all(|i| emu
            .state
            .read_space(emu.state.ram_space(), block + i, 1)
            .unwrap()[0]
            == 0),
        "GPTR zeroes the block"
    );

    // Lock counts: two locks need two unlocks, and a third is an error.
    assert_eq!(call(&mut emu, "GlobalLock", &[block]), block);
    assert_eq!(call(&mut emu, "GlobalLock", &[block]), block);
    assert_eq!(
        call(&mut emu, "GlobalUnlock", &[block]),
        1,
        "still locked once"
    );
    assert_eq!(call(&mut emu, "GlobalUnlock", &[block]), 0, "now unlocked");
    assert_eq!(emu.win_last_error, 0);
    assert_eq!(call(&mut emu, "GlobalUnlock", &[block]), 0);
    assert_eq!(emu.win_last_error, 158, "ERROR_NOT_LOCKED");

    // A pointer into the block names the block.
    assert_eq!(call(&mut emu, "GlobalHandle", &[block + 10]), block);

    // Growing carries the contents and zeroes the tail; shrinking stays put.
    plant(&mut emu, block, "keep");
    let grown = call(&mut emu, "GlobalReAlloc", &[block, 64, 0x42]);
    assert_ne!(grown, 0);
    assert_eq!(read_c_string(&mut emu, grown), "keep");
    assert_eq!(call(&mut emu, "GlobalSize", &[grown]), 64);
    assert_eq!(call(&mut emu, "GlobalReAlloc", &[grown, 8, 0x2]), grown);
    assert_eq!(call(&mut emu, "GlobalSize", &[grown]), 8);

    // Free answers NULL; the stale handle is then invalid everywhere.
    assert_eq!(call(&mut emu, "GlobalFree", &[grown]), 0);
    assert_eq!(call(&mut emu, "GlobalSize", &[grown]), 0);
    assert_eq!(emu.win_last_error, 6, "ERROR_INVALID_HANDLE");
    assert_eq!(
        call(&mut emu, "GlobalFree", &[grown]),
        grown,
        "a bad free hands the handle back"
    );
    assert_eq!(call(&mut emu, "GlobalLock", &[grown]), 0);
}

#[test]
fn wsprintf_formats_what_it_documents_and_stops_on_what_it_does_not() {
    let mut emu = windows_emulator();
    let buffer = SCRATCH;
    let format = |emu: &mut Emulator, text: &str, args: &[u64]| -> String {
        plant(emu, SCRATCH + 0x1000, text);
        let mut all = vec![buffer, SCRATCH + 0x1000];
        all.extend_from_slice(args);
        let n = call(emu, "wsprintfA", &all);
        let out = read_c_string(emu, buffer);
        assert_eq!(n as usize, out.len(), "the return is the length of {out:?}");
        out
    };
    let text = plant(&mut emu, SCRATCH + 0x2000, "abcdef");
    assert_eq!(
        format(
            &mut emu,
            "%d|%5d|%-5d|%05d",
            &[u64::from((-7i32) as u32), 42, 42, 42]
        ),
        "-7|   42|42   |00042"
    );
    assert_eq!(
        format(&mut emu, "%x %X %#x %u", &[255, 255, 255, NEG1]),
        "ff FF 0xff 4294967295"
    );
    assert_eq!(
        format(&mut emu, "%s|%.3s|%8s|%-8s|", &[text, text, text, text]),
        "abcdef|abc|  abcdef|abcdef  |"
    );
    assert_eq!(
        format(&mut emu, "%c%c %%", &[u64::from(b'o'), u64::from(b'k')]),
        "ok %"
    );
    assert_eq!(format(&mut emu, "%s", &[0]), "(null)");
    assert_eq!(format(&mut emu, "%*d|%.4d", &[6, 12, 12]), "    12|0012");
    assert_eq!(format(&mut emu, "%p", &[0xABC]), "0000000000000ABC");

    // An unknown conversion would print differently on Windows: stop.
    plant(&mut emu, SCRATCH + 0x1000, "%f");
    let os = std::mem::replace(&mut emu.os, std::sync::Arc::new(BareMetalEnv::new()));
    emu.write_register_u64(emu.arch.cc.arg_regs()[0], buffer)
        .unwrap();
    emu.write_register_u64(emu.arch.cc.arg_regs()[1], SCRATCH + 0x1000)
        .unwrap();
    assert!(os.dispatch_hle(&mut emu, "wsprintfA").is_err());
    emu.os = os;
}

#[test]
fn legacy_file_calls_use_the_guest_file_system() {
    let mut emu = windows_emulator();
    let name = plant(&mut emu, SCRATCH + 0x100, "C:\\Some\\Dir\\INPUT.bin");
    let handle = call(&mut emu, "_lopen", &[name, 0]);
    assert_ne!(handle, NEG1);

    let out = SCRATCH + 0x200;
    assert_eq!(call(&mut emu, "_lread", &[handle, out, 5]), 5);
    assert_eq!(read_c_string(&mut emu, out).get(..5), Some("FIRST"));
    assert_eq!(
        call(&mut emu, "_llseek", &[handle, 0, 1]),
        5,
        "current position"
    );
    assert_eq!(
        call(&mut emu, "_llseek", &[handle, u64::from((-2i32) as u32), 2]),
        6,
        "from end"
    );
    assert_eq!(
        call(
            &mut emu,
            "_llseek",
            &[handle, u64::from((-100i32) as u32), 0]
        ),
        NEG1,
        "before the start"
    );
    assert_eq!(
        call(&mut emu, "_lread", &[handle, out, 100]),
        2,
        "only what is left"
    );
    assert_eq!(
        call(&mut emu, "_lread", &[handle, out, 100]),
        0,
        "end of file"
    );
    assert_eq!(call(&mut emu, "_lclose", &[handle]), 0);
    assert_eq!(call(&mut emu, "_lclose", &[handle]), NEG1, "closed twice");
    assert_eq!(
        call(&mut emu, "_lread", &[handle, out, 1]),
        NEG1,
        "read after close"
    );

    // A missing file, and a write-only handle that cannot be read.
    let missing = plant(&mut emu, SCRATCH + 0x300, "nope.bin");
    assert_eq!(call(&mut emu, "_lopen", &[missing, 0]), NEG1);
    assert_eq!(emu.win_last_error, 2);
    let write_only = call(&mut emu, "_lopen", &[name, 1]);
    assert_ne!(write_only, NEG1);
    assert_eq!(call(&mut emu, "_lread", &[write_only, out, 1]), NEG1);
    assert_eq!(emu.win_last_error, 5);

    // A host file is out of reach when the policy denies it, as for CreateFile.
    emu.vfs.host_files = HostFiles::Deny;
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let host = plant(&mut emu, SCRATCH + 0x500, manifest);
    assert_eq!(call(&mut emu, "_lopen", &[host, 0]), NEG1);
    assert_eq!(emu.win_last_error, 2);

    // OpenFile fills the OFSTRUCT and OF_EXIST leaves nothing open.
    let ofstruct = SCRATCH + 0x400;
    assert_eq!(call(&mut emu, "OpenFile", &[name, ofstruct, 0x4000]), 1);
    assert_eq!(
        read_c_string(&mut emu, ofstruct + 8),
        "C:\\Some\\Dir\\INPUT.bin"
    );
    assert_eq!(
        call(&mut emu, "OpenFile", &[missing, ofstruct, 0x4000]),
        NEG1
    );
    let code = emu
        .state
        .read_space(emu.state.ram_space(), ofstruct + 2, 2)
        .unwrap();
    assert_eq!(u16::from_le_bytes([code[0], code[1]]), 2, "nErrCode");
}

#[test]
fn profile_calls_read_ini_files_including_the_listing_forms() {
    let mut emu = windows_emulator();
    let file = plant(&mut emu, SCRATCH + 0x100, "C:\\app\\CFG.INI");
    let net = plant(&mut emu, SCRATCH + 0x120, "NET");
    let host = plant(&mut emu, SCRATCH + 0x130, "Host");
    let none = plant(&mut emu, SCRATCH + 0x140, "none");
    let out = SCRATCH + 0x200;

    assert_eq!(
        call(
            &mut emu,
            "GetPrivateProfileStringA",
            &[net, host, none, out, 64, file]
        ),
        7
    );
    assert_eq!(read_c_string(&mut emu, out), "example");
    // Truncated to the buffer, with room for the terminator.
    assert_eq!(
        call(
            &mut emu,
            "GetPrivateProfileStringA",
            &[net, host, none, out, 4, file]
        ),
        3
    );
    assert_eq!(read_c_string(&mut emu, out), "exa");
    // A missing key, section, or file answers the default.
    let absent = plant(&mut emu, SCRATCH + 0x150, "absent");
    assert_eq!(
        call(
            &mut emu,
            "GetPrivateProfileStringA",
            &[net, absent, none, out, 64, file]
        ),
        4
    );
    assert_eq!(read_c_string(&mut emu, out), "none");
    let nofile = plant(&mut emu, SCRATCH + 0x160, "other.ini");
    assert_eq!(
        call(
            &mut emu,
            "GetPrivateProfileStringA",
            &[net, host, none, out, 64, nofile]
        ),
        4
    );
    // NULL key lists the keys, NUL separated, double-NUL terminated.
    assert_eq!(
        call(
            &mut emu,
            "GetPrivateProfileStringA",
            &[net, 0, none, out, 64, file]
        ),
        10
    );
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), out, 12)
            .unwrap(),
        b"host\0port\0\0\0"
    );
    // NULL section lists the sections.
    assert_eq!(
        call(
            &mut emu,
            "GetPrivateProfileStringA",
            &[0, 0, none, out, 64, file]
        ),
        4
    );
    assert_eq!(
        emu.state.read_space(emu.state.ram_space(), out, 6).unwrap(),
        b"net\0\0\0"
    );

    let port = plant(&mut emu, SCRATCH + 0x170, "port");
    assert_eq!(
        call(&mut emu, "GetPrivateProfileIntA", &[net, port, 1, file]),
        8080
    );
    assert_eq!(
        call(&mut emu, "GetPrivateProfileIntA", &[net, absent, 77, file]),
        77
    );
    assert_eq!(
        call(&mut emu, "GetPrivateProfileIntA", &[net, host, 77, file]),
        0,
        "present but not a number"
    );
}

/// `CreateFileA` and `_lopen` name the same files: one seeded name is found by
/// both, whatever directory and case the program spells.
#[test]
fn createfile_and_lopen_see_the_same_files() {
    let mut emu = windows_emulator();
    let name = plant(&mut emu, SCRATCH + 0x100, "C:\\Some\\Dir\\INPUT.bin");
    // GENERIC_READ, OPEN_EXISTING.
    let handle = call(&mut emu, "CreateFileA", &[name, 0x8000_0000, 0, 0, 3, 0, 0]);
    assert_ne!(handle & 0xFFFF_FFFF, 0xFFFF_FFFF, "CreateFileA found it");
    // A handle from one family works with the other, as on Windows.
    let out = SCRATCH + 0x200;
    assert_eq!(call(&mut emu, "_lread", &[handle, out, 5]), 5);
    assert_eq!(read_c_string(&mut emu, out).get(..5), Some("FIRST"));
    assert_eq!(call(&mut emu, "_lclose", &[handle]), 0);
}

/// A checkpoint restore puts the lock counts back with the rest of the
/// environment.
#[test]
fn a_restore_puts_the_lock_counts_back() {
    let mut emu = windows_emulator();
    let block = call(&mut emu, "GlobalAlloc", &[0, 16]);
    assert_eq!(call(&mut emu, "GlobalLock", &[block]), block);
    let saved = emu.os.capture_concolic_state().expect("capture");
    assert_eq!(call(&mut emu, "GlobalLock", &[block]), block);
    emu.os
        .restore_concolic_state(saved.as_deref())
        .expect("restore");
    assert_eq!(
        call(&mut emu, "GlobalUnlock", &[block]),
        0,
        "one lock was held"
    );
    assert_eq!(emu.win_last_error, 0);
    assert_eq!(call(&mut emu, "GlobalUnlock", &[block]), 0);
    assert_eq!(emu.win_last_error, 158, "ERROR_NOT_LOCKED");
}

/// The guest chooses the width and precision. The output is cut at 1024 bytes,
/// so a huge one must not be built first.
#[test]
fn wsprintf_bounds_a_guest_chosen_width_and_precision() {
    let mut emu = windows_emulator();
    let format = plant(&mut emu, SCRATCH + 0x100, "%.100000d");
    let out = SCRATCH + 0x1000;
    assert_eq!(call(&mut emu, "wsprintfA", &[out, format, 7]), 1023);
    let text = read_c_string(&mut emu, out);
    assert_eq!(text.len(), 1023);
    assert!(text.bytes().all(|b| b == b'0'), "{text:?}");
}

/// The case-and-directory fallback finds files that are there. It must not make
/// a creation request see one: `CREATE_NEW` elsewhere is a new file.
#[test]
fn creating_a_file_does_not_match_a_seeded_name_in_another_directory() {
    let mut emu = windows_emulator();
    let name = plant(&mut emu, SCRATCH + 0x100, "C:\\tmp\\input.bin");
    // GENERIC_WRITE, CREATE_NEW.
    let handle = call(&mut emu, "CreateFileA", &[name, 0x4000_0000, 0, 0, 1, 0, 0]);
    assert_ne!(handle & 0xFFFF_FFFF, 0xFFFF_FFFF, "CreateFileA created it");
    assert_eq!(emu.win_last_error, 0);
}
