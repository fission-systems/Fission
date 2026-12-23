//! `PEB.Ldr` as a guest sees it after the real start-up order: `load_pe` maps
//! the PEB, `Emulator::new` installs the loader data (through
//! `patch_imports`), and `apply_windows_image` sets the stack and the TEB
//! segment base. The unit tests in `os::windows::ldr` build the PEB by hand;
//! this checks the pointer survives the production sequence, with page-fault
//! enforcement on so an unmapped read fails instead of reading zeroes.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::WindowsEnv;
use fission_emulator::os::windows::peb_teb::{PEB_ADDR_32, PEB_ADDR_64};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn started(fixture: &str) -> (Emulator, u64) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).expect("load");
    let image_base = binary.inner().image_base;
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
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(WindowsEnv::new())).expect("emulator");
    emu.apply_windows_image(info).expect("image");
    emu.state.enforce_page_faults = true;
    (emu, image_base)
}

fn word(emu: &mut Emulator, addr: u64, is_64bit: bool) -> u64 {
    let ram = emu.state.ram_space();
    let len = if is_64bit { 8 } else { 4 };
    let bytes = emu.state.read_space(ram, addr, len).expect("mapped");
    let mut wide = [0u8; 8];
    wide[..len].copy_from_slice(&bytes);
    u64::from_le_bytes(wide)
}

#[test]
fn peb_ldr_lists_the_executable_first_after_start_up() {
    for (fixture, is_64bit) in [
        ("win_x64_exit.exe", true),
        ("win_x86_legacy_apis.exe", false),
    ] {
        let (mut emu, image_base) = started(fixture);
        let (peb, ldr_off, load_head, dll_base) = if is_64bit {
            (PEB_ADDR_64, 0x18, 0x10, 0x30)
        } else {
            (PEB_ADDR_32, 0x0C, 0x0C, 0x18)
        };
        let ldr = word(&mut emu, peb + ldr_off, is_64bit);
        assert_ne!(ldr, 0, "{fixture}: PEB.Ldr");
        // InLoadOrderModuleList: the first entry is the executable itself,
        // and the PEB's own ImageBaseAddress was not overwritten.
        let first = word(&mut emu, ldr + load_head, is_64bit);
        assert_ne!(first, ldr + load_head, "{fixture}: empty load list");
        assert_eq!(
            word(&mut emu, first + dll_base, is_64bit),
            image_base,
            "{fixture}: first module DllBase"
        );
        let image_base_off = if is_64bit { 0x10 } else { 0x08 };
        assert_eq!(
            word(&mut emu, peb + image_base_off, is_64bit),
            image_base,
            "{fixture}: PEB.ImageBaseAddress"
        );
    }
}
