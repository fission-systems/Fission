//! Decoder `globalset` context commits in the emulator (issue #2035).
//!
//! SLEIGH attaches static context changes to an instruction with `globalset`:
//! a Thumb-2 `IT` commits its predicate for the instructions after it, a
//! Blackfin `LSETUP` commits `lpend` at the loop end, an ARM `BLX` immediate
//! commits Thumb mode at its target. The emulator used to decode every
//! instruction with one baseline context and drop these commits, so IT-block
//! instructions ran unconditionally and a Blackfin hardware loop ran once.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const STOP: u64 = 0x2000;

fn raw_emulator(code: &[u8], language: &str, entry: u64, max_inst: u64, thumb: bool) -> Emulator {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .is_64bit(false)
        .image_base(entry)
        .entry_point(entry)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: entry,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(language)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("raw frontends")
        .into_iter()
        .next()
        .expect("raw frontend");
    let thumb_context = thumb.then(|| {
        sleigh
            .low_bit_code_mode_override()
            .expect("language has a low-bit code mode")
    });
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("raw ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("raw emulator")
    .with_max_inst(Some(max_inst));
    if let Some(context) = thumb_context {
        emu.set_decode_context(Some(context));
    }
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(entry & !0xfff, 0x1000, prot::RWX, true);
    emu.state.write_space(ram, entry, code).unwrap();
    emu.pc = entry;
    emu
}

fn run_arm_until_stop(emu: &mut Emulator) {
    emu.write_register_u64("lr", STOP).unwrap();
    let outcome = emu.run_until_pc(STOP).expect("ARM run");
    if !matches!(outcome, RunOutcome::Returned) {
        let pc = emu.pc;
        let inst = emu.inst_count;
        let r0 = emu.read_register_u64("r0").unwrap();
        let r1 = emu.read_register_u64("r1").unwrap();
        let r2 = emu.read_register_u64("r2").unwrap();
        let r3 = emu.read_register_u64("r3").unwrap();
        let lr = emu.read_register_u64("lr").unwrap();
        panic!(
            "{outcome:?} pc={pc:#x} inst={inst} r0={r0:#x} r1={r1:#x} r2={r2:#x} r3={r3:#x} lr={lr:#x}"
        );
    }
}

/// `cmp r0,r1; it ge; movge r0,r1; bx lr`: the conditional move runs only
/// when r0 >= r1. Without the IT block's `condit` commit it always runs.
#[test]
fn thumb_it_single_instruction_is_predicated() {
    let code = [
        0x88, 0x42, // cmp r0, r1
        0xa8, 0xbf, // it ge
        0x08, 0x46, // movge r0, r1
        0x70, 0x47, // bx lr
    ];
    for (r0, r1, expected) in [(3u64, 5u64, 3u64), (5, 3, 3)] {
        let mut emu = raw_emulator(&code, "ARM:LE:32:v7", 0x1000, 16, true);
        emu.write_register_u64("r0", r0).unwrap();
        emu.write_register_u64("r1", r1).unwrap();
        run_arm_until_stop(&mut emu);
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected,
            "imin({r0},{r1})"
        );
    }
}

/// `cmp r0,#0; it mi; rsbmi r0,r0,#0; bx lr`: negation runs only for a
/// negative operand.
#[test]
fn thumb_it_negative_condition_is_predicated() {
    let code = [
        0x00, 0x28, // cmp r0, #0
        0x48, 0xbf, // it mi
        0x40, 0x42, // rsbmi r0, r0, #0
        0x70, 0x47, // bx lr
    ];
    for (input, expected) in [(5u64, 5u64), (5u64.wrapping_neg() & 0xffff_ffff, 5)] {
        let mut emu = raw_emulator(&code, "ARM:LE:32:v7", 0x1000, 16, true);
        emu.write_register_u64("r0", input).unwrap();
        run_arm_until_stop(&mut emu);
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected,
            "iabs({input:#x})"
        );
    }
}

/// Multi-instruction IT blocks: `ite eq`, `itt eq`, `itet eq` and `itte eq`,
/// run with both a zero and a non-zero comparison. The predicate commits for
/// each instruction in the block must shift/clear at the right address, not
/// leak past the block.
#[test]
fn thumb_multi_instruction_it_blocks_shift_the_predicate() {
    // cmp r2,#0; ite eq; moveq r0,#1; movne r0,#2
    let ite = [0x00, 0x2a, 0x0c, 0xbf, 0x01, 0x20, 0x02, 0x20, 0x70, 0x47];
    for (r2, expected) in [(0u64, 1u64), (1, 2)] {
        let mut emu = raw_emulator(&ite, "ARM:LE:32:v7", 0x1000, 24, true);
        emu.write_register_u64("r2", r2).unwrap();
        run_arm_until_stop(&mut emu);
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected,
            "ite eq r2={r2}"
        );
    }

    // cmp r2,#0; itt eq; moveq r0,#1; moveq r3,#3
    let itt = [0x00, 0x2a, 0x04, 0xbf, 0x01, 0x20, 0x03, 0x23, 0x70, 0x47];
    for (r2, expected_r0, expected_r3) in [(0u64, 1u64, 3u64), (1, 0, 0)] {
        let mut emu = raw_emulator(&itt, "ARM:LE:32:v7", 0x1000, 24, true);
        emu.write_register_u64("r2", r2).unwrap();
        run_arm_until_stop(&mut emu);
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected_r0,
            "itt eq r2={r2}"
        );
        assert_eq!(
            emu.read_register_u64("r3").unwrap(),
            expected_r3,
            "itt eq r2={r2}"
        );
    }

    // cmp r2,#0; itet eq; moveq r0,#1; movne r0,#2; moveq r3,#4
    let itet = [
        0x00, 0x2a, 0x0a, 0xbf, 0x01, 0x20, 0x02, 0x20, 0x04, 0x23, 0x70, 0x47,
    ];
    for (r2, expected_r0, expected_r3) in [(0u64, 1u64, 4u64), (1, 2, 0)] {
        let mut emu = raw_emulator(&itet, "ARM:LE:32:v7", 0x1000, 24, true);
        emu.write_register_u64("r2", r2).unwrap();
        run_arm_until_stop(&mut emu);
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected_r0,
            "itet eq r2={r2}"
        );
        assert_eq!(
            emu.read_register_u64("r3").unwrap(),
            expected_r3,
            "itet eq r2={r2}"
        );
    }

    // cmp r2,#0; itte eq; moveq r0,#1; moveq r1,#2; movne r3,#3
    let itte = [
        0x00, 0x2a, 0x06, 0xbf, 0x01, 0x20, 0x02, 0x21, 0x03, 0x23, 0x70, 0x47,
    ];
    for (r2, expected_r0, expected_r1, expected_r3) in [(0u64, 1u64, 2u64, 0u64), (1, 0, 0, 3)] {
        let mut emu = raw_emulator(&itte, "ARM:LE:32:v7", 0x1000, 24, true);
        emu.write_register_u64("r2", r2).unwrap();
        run_arm_until_stop(&mut emu);
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected_r0,
            "itte eq r2={r2}"
        );
        assert_eq!(
            emu.read_register_u64("r1").unwrap(),
            expected_r1,
            "itte eq r2={r2}"
        );
        assert_eq!(
            emu.read_register_u64("r3").unwrap(),
            expected_r3,
            "itte eq r2={r2}"
        );
    }
}

/// Blackfin `LSETUP`: the `lsetup` instruction commits `lpend`, `lpc` and
/// `lpdelta` at the loop-end instruction (0x100e). Without that commit the
/// loop body is decoded as plain instructions and runs once.
#[test]
fn blackfin_lsetup_hardware_loop_runs_the_committed_iterations() {
    // crates/fission-sleigh/fixtures/unlace_processors/fixtures/blackfin/sum_loop.bin
    // sum at 0x1000: P0=R0; P1=R1; R0=0; LSETUP (1f,2f) LC0=P1; 1: R1=[P0++]; 2: R0+=R1; RTS
    let code: [u8; 16] = [
        0x00, 0x32, 0x09, 0x32, 0x00, 0x60, 0xa2, 0xe0, 0x03, 0x10, 0x01, 0x90, 0x08, 0x50, 0x10,
        0x00,
    ];
    let mut emu = raw_emulator(&code, "Blackfin:LE:32:default", 0x1000, 64, false);
    emu.write_register_u64("R0", 0x1000).unwrap();
    emu.write_register_u64("R1", 2).unwrap();
    emu.write_register_u64("RETS", STOP).unwrap();
    let outcome = emu.run_until_pc(STOP).expect("Blackfin run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(
        emu.read_register_u64("R0").unwrap(),
        0x12ab_9200,
        "sum of the image's first two words mod 2^32"
    );
}

/// Single-stepping through an IT block re-collects a block at each
/// instruction address; the predicate committed at `inst_next` must still be
/// there for the next step.
#[test]
fn thumb_it_survives_single_stepping_between_instructions() {
    // cmp r2,#0; ite eq; moveq r0,#1; movne r0,#2; bx lr
    let code = [0x00, 0x2a, 0x0c, 0xbf, 0x01, 0x20, 0x02, 0x20, 0x70, 0x47];
    for (r2, expected) in [(0u64, 1u64), (1, 2)] {
        let mut emu = raw_emulator(&code, "ARM:LE:32:v7", 0x1000, 64, true);
        emu.write_register_u64("r2", r2).unwrap();
        emu.write_register_u64("lr", STOP).unwrap();
        while emu.pc != STOP {
            emu.step_instruction().expect("step");
        }
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected,
            "single-stepped ite eq r2={r2}"
        );
    }
}

/// ARM `blx #imm` commits Thumb mode at the direct target with
/// `globalset(reloc, TMode)`; without carrying that commit the target bytes
/// decode as ARM instead of Thumb.
#[test]
fn arm_blx_immediate_switches_to_thumb_at_the_committed_target() {
    // 0x1000: mov r0,#5
    // 0x1004: blx 0x1010 (Thumb)
    // 0x1008: nop ; 0x100c: nop
    // 0x1010: adds r0,#2 ; 0x1012: bx lr
    let code = [
        0x05, 0x00, 0xa0, 0xe3, // mov r0, #5
        0x01, 0x00, 0x00, 0xfa, // blx 0x1010
        0x00, 0xf0, 0x20, 0xe3, // nop
        0x00, 0xf0, 0x20, 0xe3, // nop
        0x02, 0x30, // thumb: adds r0, #2
        0x70, 0x47, // bx lr
    ];
    let mut emu = raw_emulator(&code, "ARM:LE:32:v7", 0x1000, 32, false);
    let outcome = emu.run_until_pc(0x1008).expect("ARM blx run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 7);
}

/// A static `blx` changes mode through `globalset` alone. The callee's return
/// commits the caller's mode at run time, which has to win over the flowing
/// context that `globalset` left behind.
#[test]
fn a_return_from_a_static_blx_restores_the_callers_isa_mode() {
    // ARM caller, Thumb callee:
    // mov r4,lr; blx 0x1014; add r0,#1; bx r4; nop; thumb: movs r0,#5; bx lr
    let arm_to_thumb: &[u8] = &[
        0x0e, 0x40, 0xa0, 0xe1, 0x02, 0x00, 0x00, 0xfa, 0x01, 0x00, 0x80, 0xe2, 0x14, 0xff, 0x2f,
        0xe1, 0x00, 0xf0, 0x20, 0xe3, 0x05, 0x20, 0x70, 0x47,
    ];
    // Thumb caller, ARM callee:
    // mov r4,lr; blx 0x100c; adds r0,#1; bx r4; nop; arm: mov r0,#5; bx lr
    let thumb_to_arm: &[u8] = &[
        0x74, 0x46, 0x00, 0xf0, 0x04, 0xe8, 0x01, 0x30, 0x20, 0x47, 0x00, 0xbf, 0x05, 0x00, 0xa0,
        0xe3, 0x1e, 0xff, 0x2f, 0xe1,
    ];
    for (code, thumb) in [(arm_to_thumb, false), (thumb_to_arm, true)] {
        let mut emu = raw_emulator(code, "ARM:LE:32:v7", 0x1000, 32, thumb);
        run_arm_until_stop(&mut emu);
        assert_eq!(emu.read_register_u64("r0").unwrap(), 6, "thumb={thumb}");
    }
}

/// An IT block ending in a conditional branch: the branch is taken only when
/// its predicate holds, and the fall-through after the block is unconditional
/// again.
#[test]
fn thumb_it_block_conditional_branch_and_fallthrough() {
    // cmp r0,r1; itt eq; moveq r0,#7; bxeq lr; movs r0,#9; bx lr
    let code = [
        0x88, 0x42, 0x04, 0xbf, 0x07, 0x20, 0x70, 0x47, 0x09, 0x20, 0x70, 0x47,
    ];
    for (r0, r1, expected) in [(5u64, 5u64, 7u64), (5, 6, 9)] {
        let mut emu = raw_emulator(&code, "ARM:LE:32:v7", 0x1000, 24, true);
        emu.set_call_frame(&[r0, r1], STOP)
            .expect("AAPCS call frame");
        let outcome = emu.run_until_pc(STOP).expect("ARM run");
        assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected,
            "iseq({r0},{r1})"
        );
    }
}

/// A call target may carry the ABI's Thumb bit-0 marker; the emulator aligns
/// it and selects Thumb decoding instead of reading bytes from the odd
/// address.
#[test]
fn an_odd_call_target_selects_thumb_mode_and_aligns() {
    let code = [0x88, 0x42, 0xa8, 0xbf, 0x08, 0x46, 0x70, 0x47];
    let mut emu = raw_emulator(&code, "ARM:LE:32:v7", 0x1000, 16, false);
    emu.set_call_frame(&[3, 5], STOP).expect("AAPCS call frame");
    emu.pc = emu.normalize_low_bit_code_entry(0x1001);
    assert_eq!(emu.pc, 0x1000);
    let outcome = emu.run_until_pc(STOP).expect("ARM run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 3);
}
