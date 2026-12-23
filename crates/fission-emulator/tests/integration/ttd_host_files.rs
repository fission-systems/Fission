//! A replay is told what the host filesystem first told the guest.
//!
//! The guest opens `pass.txt`, checks it is the 8 bytes `FILEPASS` and exits
//! 0 (any other exit code names the check that failed). Here `pass.txt` is an
//! alias for a real host file. The host file changes, or goes away, after the
//! first run; a replay that read it again would see the new world and fail a
//! check. Exit 0 from the replay can only come from the log.

use std::path::{Path, PathBuf};

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// A scratch directory that is removed when it goes out of scope.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fission_ttd_{tag}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// The open/fstat/read fixture on a recording emulator whose `pass.txt` is
/// the host file at `host`, with the step-0 snapshot the debug backend takes.
fn build(host: &Path) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_open_read_close.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let image = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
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
        .with_max_inst(Some(100_000))
        .with_ttd(4);
    emu.vfs.alias_host("pass.txt", host);
    emu.apply_linux_image(image).expect("image");
    emu.record_ttd_snapshot();
    emu
}

/// Run to the end, then make the host different, then seek to step 0 and run
/// on: the guest opens the file again.
fn replay_after(tag: &str, change_host: impl FnOnce(&Path)) {
    let scratch = Scratch::new(tag);
    let host = scratch.0.join("pass.txt");
    std::fs::write(&host, b"FILEPASS").expect("host file");
    let mut emu = build(&host);
    emu.run().expect("run");
    assert_eq!(emu.exit_code, Some(0), "the straight run passes its checks");
    let end = emu.inst_count;

    change_host(&host);
    emu.ttd_seek(0).expect("seek back to before the open");
    assert_eq!(emu.exit_code, None, "the exit is undone with the rest");
    emu.run().expect("run on over the open");
    assert_eq!(emu.inst_count, end);
    assert_eq!(
        emu.exit_code,
        Some(0),
        "the replay opened the host file as it is now, not as it was"
    );
}

#[test]
fn a_replay_over_an_open_is_told_the_contents_the_first_run_read() {
    replay_after("changed", |host| {
        std::fs::write(host, b"OTHER").expect("change host file")
    });
}

#[test]
fn a_replay_over_an_open_still_finds_a_file_the_host_has_since_lost() {
    replay_after("removed", |host| {
        std::fs::remove_file(host).expect("remove host file")
    });
}
