//! Dynamic libc file calls must use the guest VFS, just like Linux syscalls.

use std::path::PathBuf;

use anyhow::{Context, Result};
use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_open_read_close.elf")
}

fn run_file_lifecycle(seed_file: bool) -> Result<Emulator> {
    let path = fixture();
    let binary =
        LoadedBinary::from_file(&path).with_context(|| format!("load {}", path.display()))?;
    let mut state = MachineState::new();
    let image = fission_emulator::os::linux::loader::load_elf(&mut state, &binary)?;
    let load_spec = binary
        .load_spec()
        .context("binary missing load_spec")?
        .clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .context("no Sleigh frontend")?;
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))?;
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))?
        .with_max_inst(Some(100_000));
    if seed_file {
        emu.vfs.seed_path("pass.txt", b"FILEPASS".to_vec());
    } else {
        emu.vfs.host_files = fission_emulator::os::vfs::HostFiles::Deny;
    }
    emu.apply_linux_image(image)?;
    emu.run()?;
    Ok(emu)
}

#[test]
fn dynamic_open_fstat_lseek_read_close_share_the_vfs_descriptor() {
    let emu =
        run_file_lifecycle(true).unwrap_or_else(|error| panic!("dynamic file calls: {error:#}"));
    assert!(
        emu.halt_requested,
        "expected guest to halt: {}",
        emu.metrics.summary_line()
    );
    assert_eq!(
        emu.exit_code,
        Some(0),
        "guest could not complete the VFS file lifecycle: {}",
        emu.metrics.summary_line()
    );
    for name in ["open", "fstat", "lseek", "read", "close"] {
        assert_eq!(
            emu.metrics.hle_miss_count(name),
            0,
            "{name} was not modelled: {}",
            emu.metrics.summary_line()
        );
    }
}

#[test]
fn dynamic_open_of_missing_path_returns_failure() {
    let emu =
        run_file_lifecycle(false).unwrap_or_else(|error| panic!("dynamic missing file: {error:#}"));
    assert_eq!(
        emu.exit_code,
        Some(1),
        "open of an unknown path should fail before fstat: {}",
        emu.metrics.summary_line()
    );
    assert_eq!(emu.metrics.hle_miss_count("open"), 0);
}
