//! A masked vector load touches only the elements its mask selects: an element
//! whose mask bit is clear is not read, so it cannot fault even when it lies on
//! an unmapped page, while a selected element on that page does fault.
//!
//! `vmaskmovps xmm0, xmm1, [rax]` is lifted to per-element conditional loads.
//! As a single whole-operand read it faulted on the excluded elements too.

use crate::userop_dispatch::x64_machine;
use fission_emulator::Emulator;

/// `vmaskmovps xmm0, xmm1, [rax]`
const VMASKMOVPS_LOAD: [u8; 5] = [0xc4, 0xe2, 0x71, 0x2c, 0x00];
const PAGE_END: u64 = 0x5000_1000;

fn reg(emu: &Emulator, name: &str) -> (u64, u64) {
    let (space, offset, _) = emu.register_map[name];
    (space, offset)
}

fn set_xmm(emu: &mut Emulator, name: &str, dwords: [u32; 4]) {
    let (space, offset) = reg(emu, name);
    let bytes: Vec<u8> = dwords.iter().flat_map(|d| d.to_le_bytes()).collect();
    emu.state.write_space(space, offset, &bytes).unwrap();
}

/// The operand starts 8 bytes before the end of the mapped code page, so
/// elements 0 and 1 are mapped and elements 2 and 3 are not.
fn machine(mask: [u32; 4]) -> Emulator {
    let mut emu = x64_machine(&VMASKMOVPS_LOAD, 1);
    emu.write_register_u64("RAX", PAGE_END - 8).unwrap();
    set_xmm(&mut emu, "XMM1", mask);
    set_xmm(&mut emu, "XMM0", [0xdead_beef; 4]);
    emu
}

#[test]
fn masked_off_elements_on_an_unmapped_page_do_not_fault() {
    let mut emu = machine([0x8000_0000, 0x8000_0000, 0, 0x7fff_ffff]);
    emu.run().expect("only the mapped elements are read");
    assert!(emu.last_fault.is_none() && emu.exit_signal.is_none());
    let (space, offset) = reg(&emu, "XMM0");
    let got = emu.state.read_space(space, offset, 16).unwrap();
    let want = emu
        .state
        .read_space(emu.state.ram_space(), PAGE_END - 8, 8)
        .unwrap();
    assert_eq!(&got[..8], &want[..]);
    assert_eq!(&got[8..], &[0u8; 8], "masked-off elements read as zero");
}

#[test]
fn a_selected_element_on_an_unmapped_page_faults() {
    let mut emu = machine([0x8000_0000, 0, 0x8000_0000, 0]);
    let outcome = emu.run();
    assert!(
        outcome.is_err() || emu.last_fault.is_some() || emu.exit_signal.is_some(),
        "an enabled element on an unmapped page must fault: {outcome:?}"
    );
}
