//! `Emulator::from_image`: an emulator over memory that has no file behind it.
//!
//! The fixture is a few bytes of x86 laid out by hand, so the test needs no
//! binary and no loader: a code page, and a data page that looks like an
//! import address table.

use fission_emulator::pcode::page_map::prot;
use fission_emulator::{Emulator, MachineState, RunOutcome, WindowsEnv};

const CODE: u64 = 0x0040_1000;
const IAT: u64 = 0x0040_2000;
const SENTINEL: u64 = 0x0F15_5000;
/// Four import slots holding what a process that had resolved them would:
/// addresses in system DLLs, which no emulator trampoline equals.
const SLOTS: [u32; 4] = [0x7C80_1234, 0x7C80_5678, 0x7C90_0001, 0x7C90_0002];

/// `mov eax, [IAT]; add eax, 1; ret`
fn program() -> Vec<u8> {
    let mut code = vec![0xA1];
    code.extend_from_slice(&(IAT as u32).to_le_bytes());
    code.extend_from_slice(&[0x83, 0xC0, 0x01, 0xC3]);
    code
}

fn image() -> MachineState {
    let mut state = MachineState::new();
    state.page_map.set_64bit(false);
    state
        .page_map
        .map_region(CODE, 0x1000, prot::READ | prot::EXEC, true);
    state.write_ram_unprotected(CODE, &program()).unwrap();
    state
        .page_map
        .map_region(IAT, 0x1000, prot::READ | prot::WRITE, true);
    let slots: Vec<u8> = SLOTS.iter().flat_map(|s| s.to_le_bytes()).collect();
    state.write_ram_unprotected(IAT, &slots).unwrap();
    state
}

fn windows_32(state: MachineState) -> Emulator {
    Emulator::from_image(
        state,
        "x86:LE:32:default",
        "PE",
        Box::new(WindowsEnv::new()),
    )
    .expect("emulator over an image")
}

fn page(emu: &mut Emulator, at: u64) -> Vec<u8> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, at, 0x1000).unwrap()
}

#[test]
fn the_image_runs_and_none_of_it_is_written() {
    let before_code = page(&mut windows_32(image()), CODE);
    let mut emu = windows_32(image());
    assert_eq!(page(&mut emu, CODE), before_code, "code page changed");
    assert_eq!(
        &page(&mut emu, IAT)[..16],
        &SLOTS
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect::<Vec<u8>>()[..],
        "an import slot of the image was rewritten"
    );

    // The program counter is the caller's to set; running reads the image.
    let sp = emu.arch.sp_reg;
    let stack = emu
        .state
        .page_map
        .mmap_anon(0x1000, prot::READ | prot::WRITE);
    assert_ne!(stack, 0);
    emu.write_register_u64(sp, stack + 0x800).unwrap();
    emu.set_call_frame(&[], SENTINEL).unwrap();
    emu.pc = CODE;
    emu.max_inst = Some(100);
    assert_eq!(emu.run_until_pc(SENTINEL).unwrap(), RunOutcome::Returned);
    assert_eq!(
        emu.read_register_u64("EAX").unwrap() as u32,
        SLOTS[0].wrapping_add(1)
    );
}

#[test]
fn the_os_model_learns_the_process_is_32_bit() {
    // `patch_imports` is where the Windows model picks its trampoline
    // region: below 4 GiB for a 32-bit process, where its own address space
    // can reach.
    let emu = windows_32(image());
    let (start, end) = emu.os.magic_range();
    assert!(
        start < end && end <= 0x1_0000_0000,
        "trampolines at {start:#x}..{end:#x} are outside a 32-bit address space"
    );
    assert_eq!(emu.arch.pointer_size, 4);
}

#[test]
fn a_language_that_is_not_a_sleigh_id_is_an_error() {
    for bad in ["x86", "x86:LE:wide:default", ""] {
        let error = Emulator::from_image(image(), bad, "PE", Box::new(WindowsEnv::new()))
            .err()
            .unwrap_or_else(|| panic!("`{bad}` was accepted"));
        assert!(
            error.to_string().contains("language"),
            "unhelpful error for `{bad}`: {error:#}"
        );
    }
}
