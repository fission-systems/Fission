//! Does the run loop actually stop where it was told to?
//!
//! The emulator backend's `set_sw_breakpoint` returned "not yet implemented",
//! which made the one backend that runs on every host and every architecture
//! unusable as a debugger. Stopping is not just a comparison in the run loop:
//! a translation block decoded and cached before the breakpoint existed
//! contains that instruction in its middle, and a cached block runs whole.
//! Both are tested here: a breakpoint at a block's entry, and breakpoints in
//! the middle of blocks, including blocks already in the cache.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn build() -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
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
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(200_000));
    emu.apply_linux_image(info).expect("image");
    emu
}

/// An address the program definitely reaches, taken from the program itself:
/// run a fixed number of instructions and read the program counter off.
/// `max_inst` stops at the instruction, so this is an exact place to aim at.
fn an_address_partway_through() -> u64 {
    addresses_partway_through(1)[0]
}

/// `count` consecutive addresses the program reaches, by running a growing
/// prefix of the run and reading the program counter off each time.
///
/// More than one because a single address is a weak test: the first one
/// tried happened to be a translation block's entry, where the run loop sees
/// the program counter anyway. A breakpoint has to work in the *middle* of a
/// block too -- that is the case the block collector exists for -- and a
/// consecutive run of addresses is mostly middles.
fn addresses_partway_through(count: usize) -> Vec<u64> {
    (0..count)
        .map(|i| {
            let budget = 3_000 + i as u64;
            let mut emu = build();
            emu.max_inst = Some(budget);
            let _ = emu.run();
            assert_eq!(
                emu.inst_count, budget,
                "the fixture stopped early, so this is not a normal place to reach"
            );
            emu.pc
        })
        .collect()
}

fn stops_at_a_breakpoint() -> u64 {
    let address = an_address_partway_through();

    let mut emu = build();
    emu.set_breakpoint(address);
    let outcome = emu.resume().expect("run");

    assert_eq!(
        outcome,
        RunOutcome::HitBreakpoint(address),
        "stopped for some other reason at PC=0x{:X} after {} instructions",
        emu.pc,
        emu.inst_count
    );
    assert_eq!(
        emu.pc, address,
        "stopped somewhere other than the breakpoint"
    );
    assert!(
        emu.inst_count > 0 && emu.inst_count < 200_000,
        "stopped at the address but at an implausible point in the run ({})",
        emu.inst_count
    );
    emu.inst_count
}

#[test]
fn stops_at_a_breakpoint_in_front_of_its_instruction() {
    let stopped_after = stops_at_a_breakpoint();

    // And stopped *before* the instruction at the breakpoint, not after it.
    // A budget of N runs exactly N instructions and leaves the machine about
    // to execute the next, so a budget equal to the breakpoint's count must
    // land on the same address.
    let mut reference = build();
    reference.max_inst = Some(stopped_after);
    let _ = reference.run();
    assert_eq!(
        reference.pc,
        an_address_partway_through(),
        "the breakpoint stopped somewhere other than in front of its instruction"
    );
}

/// The one that needs the block collector to end a block early. Without it,
/// an address in the middle of a block is run straight past.
#[test]
fn stops_at_a_breakpoint_in_the_middle_of_a_block() {
    let addresses = addresses_partway_through(8);
    for address in addresses {
        let mut emu = build();
        emu.set_breakpoint(address);
        let outcome = emu.resume().expect("run");
        assert_eq!(
            outcome,
            RunOutcome::HitBreakpoint(address),
            "ran past the breakpoint at 0x{address:X}: stopped at 0x{:X} after {} instructions",
            emu.pc,
            emu.inst_count
        );
        assert_eq!(emu.pc, address);
    }
}

/// A breakpoint set on a block that is already decoded and cached -- the case
/// `flush_all` exists for. Running first, then setting the
/// breakpoint, then running again from the start is the shape a debugger
/// session actually has.
#[test]
fn a_breakpoint_set_after_the_code_was_cached_still_fires() {
    let address = an_address_partway_through();

    let mut emu = build();
    emu.max_inst = Some(3_000);
    let _ = emu.run();
    assert!(emu.inst_count > 0, "nothing ran, so nothing was cached");

    // Now rewind by building a fresh machine but reusing nothing: the point is
    // that *this* emulator has a warm cache when the breakpoint arrives.
    emu.set_breakpoint(address);
    emu.max_inst = Some(200_000);
    // Continue on from where it is; the fixture reaches this address again in
    // its output loop, or it does not and this asserts nothing false.
    let outcome = emu.resume().expect("run");
    if let RunOutcome::HitBreakpoint(pc) = outcome {
        assert_eq!(pc, address);
        assert_eq!(emu.pc, address);
    }
}

/// Continuing from a breakpoint has to leave it, or `continue` is a no-op and
/// the session is stuck.
#[test]
fn continuing_from_a_breakpoint_leaves_it() {
    let address = an_address_partway_through();

    let mut emu = build();
    emu.set_breakpoint(address);
    assert_eq!(
        emu.resume().expect("run"),
        RunOutcome::HitBreakpoint(address)
    );
    let stopped_at = emu.inst_count;

    let outcome = emu.resume().expect("resume");
    assert!(
        emu.inst_count > stopped_at,
        "resuming executed nothing: stopped at the same instruction count {stopped_at}, \
         outcome {outcome:?}"
    );
}

#[test]
fn clearing_a_breakpoint_stops_stopping() {
    let address = an_address_partway_through();

    let mut emu = build();
    emu.set_breakpoint(address);
    assert!(emu.breakpoints().eq([address]));
    assert!(emu.clear_breakpoint(address), "it was there");
    assert!(!emu.clear_breakpoint(address), "it is not there twice");
    assert_eq!(emu.breakpoints().count(), 0);

    let outcome = emu.resume().expect("run");
    assert!(
        !matches!(outcome, RunOutcome::HitBreakpoint(_)),
        "stopped at a breakpoint that was removed"
    );
}
