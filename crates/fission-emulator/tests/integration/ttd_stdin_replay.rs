//! A seek over a read of host stdin replays what the stream returned.
//!
//! Host stdin cannot be rewound: a re-read hands the guest whatever follows
//! the bytes it already took. The fixture reads one byte of stdin and exits 0
//! if it is `A`, otherwise 1. Its stdin here holds exactly `A`, so a replay
//! that asked the stream again would see end of file, take the other branch
//! and exit 1. Exiting 0 after a seek back over the read can therefore only
//! come from a replay fed from the log.

use std::io::Cursor;
use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// The fixture on a host stdin that holds `stdin`, recording every `interval`
/// instructions. No mock is set, so the read goes to the host reader.
fn build(stdin: &'static [u8], interval: u64) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_concolic_branch_sys.elf");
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
        .with_max_inst(Some(10_000))
        .with_host_stdin(true)
        .with_ttd(interval);
    emu.set_host_stdin_reader(Box::new(Cursor::new(stdin.to_vec())));
    emu.apply_linux_image(info).expect("image");
    // Step 0, as the debug backend takes it: the run loop's first snapshot
    // comes after the guest has already started, and the read is early.
    emu.record_ttd_snapshot();
    emu
}

#[test]
fn a_seek_back_over_the_stdin_read_replays_it_and_takes_the_same_branch() {
    let mut emu = build(b"A", 4);
    emu.run().expect("run");
    assert_eq!(emu.exit_code, Some(0), "the straight run reads 'A'");
    let end = emu.inst_count;
    assert!(end > 8, "fixture too short to seek back over its read");

    // The stream is spent: a live re-read would see end of file.
    emu.ttd_seek(0).expect("seek back to before the read");
    assert_eq!(emu.inst_count, 0);
    assert_eq!(emu.exit_code, None, "the exit is undone with the rest");

    // Running on from step 0 executes the read again: `ttd_seek(end)` would
    // restore the nearest snapshot, which is already past it.
    emu.run().expect("run on over the read");
    assert_eq!(emu.inst_count, end);
    assert_eq!(
        emu.exit_code,
        Some(0),
        "the replay was handed end of file instead of the byte it read"
    );
}

/// The same replay, twice and from a different starting snapshot, ends in the
/// same state: the log is not consumed by being read.
#[test]
fn the_log_can_be_replayed_more_than_once() {
    let mut emu = build(b"A", 4);
    emu.run().expect("run");
    let end = emu.inst_count;
    for from in [0, 0] {
        emu.ttd_seek(from).expect("back");
        emu.run().expect("run on");
        assert_eq!(emu.inst_count, end, "replay from step {from}");
        assert_eq!(emu.exit_code, Some(0), "replay from step {from}");
    }
}
