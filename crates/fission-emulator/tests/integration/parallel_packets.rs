//! FR-V VLIW packets and M32R `||` pairs read their sources as they were before the packet and
//! transfer control after its last slot (FR-V and M32RX manuals).

use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::pcode::page_map::prot;

use crate::raw_image::raw_emulator;

const CODE: u64 = 0x1000;
const EXIT: u64 = 0x2000;

fn run(emu: &mut Emulator) {
    emu.state.page_map.map_region(EXIT, 0x1000, prot::RX, true);
    let outcome = emu.run_until_pc(EXIT).expect("run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
}

fn read(emu: &mut Emulator, name: &str) -> u64 {
    emu.read_register_u64(name).unwrap()
}

/// FR-V words. `packed` clears the pack bit: another instruction of the packet follows.
mod frv {
    const fn word(packed: bool, rd: u32, opcode: u32, rest: u32) -> u32 {
        ((!packed as u32) << 31) | (rd << 25) | (opcode << 18) | rest
    }
    pub const fn setlos(value: u16, rd: u32) -> u32 {
        (1 << 31) | (rd << 25) | (0xfc << 16) | value as u32
    }
    pub const fn ori(packed: bool, ri: u32, imm: u32, rd: u32) -> u32 {
        word(packed, rd, 0x22, (ri << 12) | imm)
    }
    pub const fn subicc(packed: bool, ri: u32, imm: u32, rd: u32) -> u32 {
        word(packed, rd, 0x15, (ri << 12) | imm)
    }
    pub const fn stdi(rd: u32, ri: u32, imm: u32) -> u32 {
        word(false, rd, 0x53, (ri << 12) | imm)
    }
    pub const fn ldi(ri: u32, imm: u32, rd: u32) -> u32 {
        word(false, rd, 0x32, (ri << 12) | imm)
    }
    pub const fn jmpl(packed: bool, ri: u32) -> u32 {
        word(packed, 0, 0x0c, ri << 12)
    }
    pub const fn calll(packed: bool, ri: u32) -> u32 {
        word(packed, 0, 0x8c, ri << 12)
    }
}

fn frv_machine(words: &[u32]) -> Emulator {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    raw_emulator(&code, "FRV:BE:32:default", CODE)
}

#[test]
fn frv_slots_read_the_registers_of_the_packet_entry() {
    let mut emu = frv_machine(&[
        frv::setlos(11, 8),
        frv::setlos(22, 9),
        // ori.p gr9,0,gr8 ; ori gr8,0,gr9 swaps the two.
        frv::ori(true, 9, 0, 8),
        frv::ori(false, 8, 0, 9),
        frv::setlos(EXIT as u16, 10),
        frv::jmpl(false, 10),
    ]);
    run(&mut emu);
    assert_eq!((read(&mut emu, "gr8"), read(&mut emu, "gr9")), (22, 11));
}

#[test]
fn frv_branch_in_an_earlier_slot_is_taken_after_the_packet() {
    let mut emu = frv_machine(&[
        frv::setlos(EXIT as u16, 10),
        frv::jmpl(true, 10),
        // Still runs, and reads gr10 from before the packet.
        frv::ori(false, 10, 1, 8),
    ]);
    run(&mut emu);
    assert_eq!(read(&mut emu, "gr8"), EXIT | 1);
}

#[test]
fn frv_call_in_a_packet_returns_past_the_packet() {
    let mut emu = frv_machine(&[
        frv::setlos(EXIT as u16, 10),
        frv::calll(true, 10),
        frv::setlos(5, 8),
    ]);
    run(&mut emu);
    assert_eq!(read(&mut emu, "gr8"), 5);
    assert_eq!(read(&mut emu, "lr"), CODE + 12);
}

#[test]
fn frv_gr0_reads_zero_after_being_written() {
    let mut emu = frv_machine(&[
        frv::setlos(5, 4),
        // subicc gr4,21,gr0,icc0 writes a negative result to gr0.
        frv::subicc(false, 4, 21, 0),
        frv::setlos(0x3000, 2),
        // The store of the gr0 pair writes zeros over what is there.
        frv::stdi(0, 2, 0),
        frv::ldi(2, 0, 7),
        frv::ori(false, 0, 0, 6),
        frv::setlos(EXIT as u16, 10),
        frv::jmpl(false, 10),
    ]);
    emu.state
        .page_map
        .map_region(0x3000, 0x1000, prot::RW, true);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, 0x3000, &[0xaa; 8]).unwrap();
    emu.write_register_u64("gr7", 9).unwrap();
    run(&mut emu);
    assert_eq!((read(&mut emu, "gr7"), read(&mut emu, "gr6")), (0, 0));
}

fn m32r_machine(halves: &[u16]) -> Emulator {
    let code: Vec<u8> = halves.iter().flat_map(|h| h.to_be_bytes()).collect();
    raw_emulator(&code, "M32R:BE:32:default", CODE)
}

#[test]
fn m32r_parallel_pair_reads_the_registers_of_the_pair_entry() {
    let mut emu = m32r_machine(&[
        0x1182, 0x9281, // mv r1,r2 || mv r2,r1
        0x1fce, 0x9381, // jmp lr || mv r3,r1
    ]);
    emu.write_register_u64("r1", 1).unwrap();
    emu.write_register_u64("r2", 2).unwrap();
    emu.write_register_u64("lr", EXIT).unwrap();
    run(&mut emu);
    assert_eq!((read(&mut emu, "r1"), read(&mut emu, "r2")), (2, 1));
    // The slot after the jump ran.
    assert_eq!(read(&mut emu, "r3"), 2);
}

#[test]
fn m32r_sequential_pair_still_reads_what_the_first_wrote() {
    let mut emu = m32r_machine(&[
        0x1182, 0x1281, // mv r1,r2 -> mv r2,r1
        0x1fce, 0x7000, // jmp lr -> nop
    ]);
    emu.write_register_u64("r1", 1).unwrap();
    emu.write_register_u64("r2", 2).unwrap();
    emu.write_register_u64("lr", EXIT).unwrap();
    run(&mut emu);
    assert_eq!((read(&mut emu, "r1"), read(&mut emu, "r2")), (2, 2));
}
