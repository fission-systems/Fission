//! A data access to an HLE import stub is an unknown in the model, not a
//! fault in the program.
//!
//! On the HLE-GOT path every import's GOT slot holds a magic trampoline the
//! emulator dispatches calls on. A *data* import (`optind`, `stdout`,
//! `program_invocation_name`: an `R_X86_64_GLOB_DAT` against a libc object)
//! gets one too, so the program's first load or store through it misses the
//! page map. Delivered as SIGSEGV, that read as a reproducible crash in
//! every dynamically linked glibc tool a fuzzing survey ran, at startup,
//! before any input was read. The run now stops with an error naming the
//! import, and the guest sees no signal it would never have received.
//!
//! Fixture: `fixtures/x64_data_import.elf` (`src/x64_data_import.S`), a PIE
//! that stores 1 to `optind` through its GOT slot and exits 0.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn emulator() -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_data_import.elf");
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
        .with_max_inst(Some(1_000));
    emu.apply_linux_image(info).expect("image");
    emu
}

#[test]
fn a_store_to_a_data_import_stops_the_run_naming_the_import() {
    let mut emu = emulator();
    let error = emu
        .run()
        .expect_err("the store through optind's GOT slot cannot complete");
    let message = format!("{error:#}");
    assert!(message.contains("optind"), "names the import: {message}");
    assert_eq!(
        emu.metrics.exit_reason.as_deref(),
        Some("unmodelled_import_data")
    );
    // Not a guest fault: no signal, no fault record a caller would report
    // as the program's crash.
    assert_eq!(emu.exit_signal, None);
    assert!(emu.last_fault.is_none(), "{:?}", emu.last_fault);
    // Stopped at the store, which did not retire (at the PIE load bias + 0x1007).
    let load_addr = emu.image_info.as_ref().expect("image info").load_addr;
    assert_eq!(emu.pc, load_addr + 0x1007);
}
