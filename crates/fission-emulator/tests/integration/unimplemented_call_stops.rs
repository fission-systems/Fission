//! With strict HLE on (a debug session), a call to an import the environment
//! has no stub for stops the run before anything is made up; without it the
//! call still returns 0 and is counted as a miss.
//!
//! The fixture's `main` calls `puts` through its PLT; the test renames the
//! import so no stub answers it. Addresses are the fixture's (`objdump -d`):
//! the `call puts@plt` at 0x1001456, the PLT jump at 0x1001490, the return
//! address 0x100145b.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const MISSING: &str = "no_such_libc_function";
const CALL_PUTS: u64 = 0x100_1456;
const PUTS_PLT: u64 = 0x100_1490;
const AFTER_CALL: u64 = 0x100_145b;

fn launch() -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let mut state = MachineState::new();
    let image = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("image");
    let spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
        .expect("frontends")
        .remove(0);
    let arch = ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary))
        .expect("architecture");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(20_000));
    emu.set_host_stdout_echo(false);
    emu.apply_linux_image(image).expect("apply image");
    let slot = emu
        .binary
        .inner()
        .iat_symbols
        .iter()
        .find(|(_, name)| name.as_str() == "puts")
        .map(|(slot, _)| *slot)
        .expect("puts import");
    emu.binary
        .inner_mut()
        .iat_symbols
        .insert(slot, MISSING.to_string());
    emu
}

/// The stub address the import's GOT slot holds: where the run stops.
fn stub_of_missing(emu: &mut Emulator) -> u64 {
    let slot = emu
        .binary
        .inner()
        .iat_symbols
        .iter()
        .find(|(_, name)| name.as_str() == MISSING)
        .map(|(slot, _)| *slot)
        .unwrap();
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, slot, 8).unwrap();
    u64::from_le_bytes(bytes.try_into().unwrap())
}

#[test]
fn strict_miss_stops_with_name_and_call_site() {
    let mut emu = launch();
    emu.set_strict_hle(true);
    let stub = stub_of_missing(&mut emu);
    let outcome = emu.resume().expect("run");
    assert_eq!(
        outcome,
        RunOutcome::Unimplemented {
            name: MISSING.to_string(),
            call_site: PUTS_PLT,
        }
    );
    assert_eq!(emu.pc, stub, "stopped at the import, before its stub");
    assert!(!emu.halt_requested);
    assert_eq!(
        emu.metrics.hle_miss_total(),
        0,
        "nothing was made up, so nothing is counted as a fabricated answer"
    );
}

#[test]
fn non_strict_miss_still_returns_0() {
    let mut emu = launch();
    emu.set_breakpoint(CALL_PUTS);
    assert_eq!(emu.resume().unwrap(), RunOutcome::HitBreakpoint(CALL_PUTS));
    emu.write_register_u64("RAX", 0xDEAD).unwrap();
    emu.clear_breakpoint(CALL_PUTS);
    emu.set_breakpoint(AFTER_CALL);
    assert_eq!(emu.resume().unwrap(), RunOutcome::HitBreakpoint(AFTER_CALL));
    assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);
    assert_eq!(emu.metrics.hle_miss_count(MISSING), 1);
}

#[test]
fn continue_after_unimplemented_stops_again() {
    let mut emu = launch();
    emu.set_strict_hle(true);
    let first = emu.resume().unwrap();
    assert!(
        matches!(first, RunOutcome::Unimplemented { .. }),
        "{first:?}"
    );
    let (pc, steps) = (emu.pc, emu.inst_count);
    let rsp = emu.read_register_u64("RSP").unwrap();
    let again = emu.resume().unwrap();
    assert_eq!(again, first, "the same call stops again");
    assert_eq!((emu.pc, emu.inst_count), (pc, steps));
    assert_eq!(
        emu.read_register_u64("RSP").unwrap(),
        rsp,
        "no return was simulated"
    );
    assert_eq!(emu.metrics.hle_miss_total(), 0);
}
