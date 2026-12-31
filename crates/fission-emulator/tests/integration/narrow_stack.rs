//! A target whose stack pointer cannot hold the 32-bit default stack top still gets a stack.

use fission_emulator::core::RunOutcome;

use crate::raw_image::raw_emulator;

#[test]
fn chip8_call_and_return_use_a_mapped_stack() {
    // 0x200: CALL 0x204 ; 0x202: (stop) ; 0x204: RET
    let mut emu = raw_emulator(
        &[0x22, 0x04, 0x00, 0x00, 0x00, 0xee],
        "CHIP8:BE:16:VIP",
        0x200,
    );
    let outcome = emu.run_until_pc(0x202).expect("CHIP8 CALL/RET");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
}
