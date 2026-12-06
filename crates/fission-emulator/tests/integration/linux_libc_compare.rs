//! The Linux libc comparison and search models answer what C answers.
//!
//! `memcmp` used to have no model at all: an AArch64 `-O0` crackme that
//! calls it got the unmodelled-stub fallback, 0, read it as "equal", and
//! accepted a wrong serial with a clean exit. The oracle here is the C
//! standard (C11 7.24.4.1 `memcmp`, 7.24.5.2 `strchr`), not another
//! implementation. Each case runs under both an x86-64 and an AArch64 image,
//! so the arguments and the return value travel through both calling
//! conventions.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::{BareMetalEnv, LinuxEnv};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Somewhere to put byte strings the guest can reach.
const SCRATCH: u64 = 0x3000_0000;
/// Unmapped: an argument pointing here must not be read as anything.
const UNMAPPED: u64 = 0x5000_0000;

const FIXTURES: [&str; 2] = ["x64_static_printf_malloc.elf", "aarch64_dyn_import.elf"];

fn linux_emulator(fixture: &str) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator");
    emu.apply_linux_image(info).expect("image");
    emu.state
        .page_map
        .map_region(SCRATCH, 0x4000, prot::RW, true);
    emu
}

/// Call one procedure the way the dispatcher does, with the arguments in the
/// calling convention's registers.
fn call(emu: &mut Emulator, name: &str, args: &[u64]) -> anyhow::Result<u64> {
    for (index, value) in args.iter().enumerate() {
        let register = emu.arch.cc.arg_regs()[index];
        emu.write_register_u64(register, *value).expect("arg");
    }
    let os = std::mem::replace(&mut emu.os, std::sync::Arc::new(BareMetalEnv::new()));
    let result = os.dispatch_hle(emu, name);
    emu.os = os;
    result?;
    Ok(emu
        .read_register_u64(emu.arch.cc.return_reg())
        .expect("return value"))
}

/// The C `int` in the return register: the low 32 bits, sign-extended.
fn int_result(raw: u64) -> i32 {
    raw as u32 as i32
}

fn plant(emu: &mut Emulator, at: u64, bytes: &[u8]) -> u64 {
    let space = emu.state.ram_space();
    emu.state.write_space(space, at, bytes).expect("plant");
    at
}

#[test]
fn memcmp_answers_equal_less_greater_and_zero_length() {
    for fixture in FIXTURES {
        let mut emu = linux_emulator(fixture);
        // The first difference is at index 2; the bytes after it disagree
        // the other way, so a compare that kept going would get the sign wrong.
        let left = plant(&mut emu, SCRATCH, b"FS\x10\xff");
        let right = plant(&mut emu, SCRATCH + 0x100, b"FS\x80\x00");
        let left_again = plant(&mut emu, SCRATCH + 0x200, b"FS\x10\xff");

        let memcmp = |emu: &mut Emulator, a, b, n| {
            int_result(call(emu, "memcmp", &[a, b, n]).expect("memcmp"))
        };
        assert_eq!(memcmp(&mut emu, left, left_again, 4), 0, "{fixture}: equal");
        assert_eq!(
            memcmp(&mut emu, left, right, 2),
            0,
            "{fixture}: equal prefix"
        );
        // 0x10 < 0x80 as unsigned char.
        assert!(memcmp(&mut emu, left, right, 4) < 0, "{fixture}: less");
        assert!(memcmp(&mut emu, right, left, 4) > 0, "{fixture}: greater");
        // Bytes are compared unsigned: 0xff is greater than 0x00, not -1.
        let high = plant(&mut emu, SCRATCH + 0x300, b"\xff");
        let low = plant(&mut emu, SCRATCH + 0x380, b"\x00");
        assert!(memcmp(&mut emu, high, low, 1) > 0, "{fixture}: unsigned");
        // NUL is data, not a terminator.
        let nul_a = plant(&mut emu, SCRATCH + 0x400, b"\x00A");
        let nul_b = plant(&mut emu, SCRATCH + 0x480, b"\x00B");
        assert!(memcmp(&mut emu, nul_a, nul_b, 2) < 0, "{fixture}: past NUL");
        // n == 0 compares nothing, not even through pointers that cannot be read.
        assert_eq!(memcmp(&mut emu, left, right, 0), 0, "{fixture}: n == 0");
        assert_eq!(
            memcmp(&mut emu, UNMAPPED, UNMAPPED + 0x10, 0),
            0,
            "{fixture}: n == 0, unmapped"
        );
        assert_eq!(
            emu.metrics.hle_miss_count("memcmp"),
            0,
            "{fixture}: memcmp is modelled"
        );
    }
}

/// A byte the emulator cannot read is not guessed: the guessed value would
/// pick the guest's branch.
#[test]
fn memcmp_on_unreadable_memory_is_an_error_not_a_guess() {
    for fixture in FIXTURES {
        let mut emu = linux_emulator(fixture);
        let left = plant(&mut emu, SCRATCH, b"abcd");
        let error = call(&mut emu, "memcmp", &[left, UNMAPPED, 4])
            .expect_err("an unreadable operand must not compare");
        assert!(
            format!("{error:#}").contains("memcmp"),
            "{fixture}: {error:#}"
        );
    }
}

#[test]
fn strchr_finds_the_first_occurrence_and_the_terminator() {
    for fixture in FIXTURES {
        let mut emu = linux_emulator(fixture);
        let serial = plant(&mut emu, SCRATCH, b"FSN-1234-59BE\0");
        let strchr = |emu: &mut Emulator, s, c| call(emu, "strchr", &[s, c]).expect("strchr");

        assert_eq!(
            strchr(&mut emu, serial, b'-' as u64),
            serial + 3,
            "{fixture}"
        );
        assert_eq!(
            strchr(&mut emu, serial, b'?' as u64),
            0,
            "{fixture}: absent"
        );
        // The terminator is part of the string.
        assert_eq!(strchr(&mut emu, serial, 0), serial + 13, "{fixture}: NUL");
        // `c` is converted to char: 0x12D is '-'.
        assert_eq!(
            strchr(&mut emu, serial, 0x12D),
            serial + 3,
            "{fixture}: char"
        );
        assert_eq!(emu.metrics.hle_miss_count("strchr"), 0, "{fixture}");
    }
}
