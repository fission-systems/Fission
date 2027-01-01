//! Execution checks for the Z80 family and its relatives.
//!
//! Expected values are what the hardware does by the vendor manuals (Zilog
//! UM0080, UM0077, DC-8297; Intel 8080/8085 programming manual); the Z80 and
//! 8080 ones were also compared with an independent Z80 library.
//!
//! Every program is a raw image at address 0 that sets its own stack pointer,
//! so it also covers the RAM a flat 16-bit image gets.

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::state::MachineState;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn run(language: &str, hex: &str) -> anyhow::Result<Emulator> {
    let hex: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let code: Vec<u8> = hex
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.clone()))
        .format("Raw Binary")
        .is_64bit(false)
        .image_base(0)
        .entry_point(0)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: 0,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(language)
        .build()?;
    let spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)?
        .into_iter()
        .next()
        .expect("frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary))?;
    let mut state = MachineState::new();
    fission_emulator::loader::map_binary_to_state(&mut state, &binary)?;
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new()))?
        .with_max_inst(Some(64));
    emu.pc = 0;
    emu.run_until_pc(code.len() as u64)?;
    // Past the program is zero-filled RAM, a run of NOPs up to the budget.
    assert!(
        emu.pc >= code.len() as u64,
        "{language}: did not reach the end"
    );
    Ok(emu)
}

#[track_caller]
fn check(language: &str, hex: &str, registers: &[(&str, u64)]) {
    let mut emu = run(language, hex).unwrap_or_else(|e| panic!("{language} {hex}: {e:#}"));
    for &(name, expected) in registers {
        let actual = emu.read_register_u64(name).unwrap();
        assert_eq!(
            actual, expected,
            "{language} `{hex}`: {name} is {actual:#x}, expected {expected:#x}"
        );
    }
}

const Z80: &str = "z80:LE:16:default";
const Z180: &str = "z180:LE:16:default";
const I8085: &str = "8085:LE:16:default";

#[test]
fn z80_adc_hl_takes_the_carry_in() {
    // scf; ld hl,0xffff; ld bc,0; adc hl,bc -> HL=0, F = Z H C
    for language in [Z80, Z180] {
        check(language, "37 21ffff 010000 ed4a", &[("HL", 0), ("F", 0x51)]);
    }
    // ld hl,0x7fff; ld bc,1; adc hl,bc -> overflow sets P/V and S
    check(Z80, "b7 21ff7f 010100 ed4a", &[("HL", 0x8000), ("F", 0x94)]);
}

#[test]
fn z80_adc_reads_the_indexed_byte() {
    // (0xb001)=5; ld ix,0xb000; ld hl,0; ld a,1; or a; adc a,(ix+1)
    check(
        Z80,
        "3e05 3201b0 dd2100b0 210000 3e01 b7 dd8e01",
        &[("A", 6)],
    );
    check(
        Z80,
        "3e05 3201b0 fd2100b0 210000 3e01 b7 fd8e01",
        &[("A", 6)],
    );
}

#[test]
fn z80_inc_keeps_carry_and_ccf_copies_it_to_h() {
    // ld sp,0xf000; scf; ld a,1; inc a; push af; pop bc (RAM under the image too)
    check(Z80, "3100f0 37 3e01 3c f5 c1", &[("BC", 0x0201)]);
    // xor a; scf; ccf -> Z and P from the xor, H = old C
    check(Z80, "af 37 3f", &[("F", 0x54)]);
}

#[test]
fn z80_daa_is_defined_for_every_flag_state() {
    // ld bc,0xe0ff; push bc; pop af; daa -> subtracts 0x66
    check(Z80, "3100f0 01ffe0 c5 f1 27", &[("A", 0x7a)]);
    // or a; ld a,0x9a; daa
    check(Z80, "b7 3e9a 27", &[("A", 0), ("F", 0x55)]);
}

#[test]
fn z80_add_iy_iy_doubles_iy() {
    // ld ix,0x1111; ld iy,0x0fff; add iy,iy
    check(Z80, "dd211111 fd21ff0f fd29", &[("IY", 0x1ffe)]);
}

#[test]
fn z80_rlc_of_an_indexed_byte_sets_parity() {
    // (0xb000)=0x80; ld ix,0xb000; ld a,0x81; or a (sets P); rlc (ix+0) -> 1, odd parity
    check(Z80, "3e80 3200b0 dd2100b0 3e81 b7 ddcb0006", &[("F", 0x01)]);
}

#[test]
fn z80_cpir_stops_on_the_first_match() {
    // (0xb000..3) = 1 2 3 ; ld a,2; ld hl,0xb000; ld bc,3; cpir
    check(
        Z80,
        "3e01 3200b0 3e02 3201b0 3e03 3202b0 3e02 2100b0 010300 edb1",
        &[("HL", 0xb002), ("BC", 1)],
    );
}

#[test]
fn i8085_adc_and_sbb_take_the_carry_in() {
    // stc; mvi a,0x0f; mvi b,0x59; adc b
    check(
        I8085,
        "37 3e0f 0659 88",
        &[("A", 0x69), ("CY_flag", 0), ("AC_flag", 1)],
    );
    // ora a; mvi a,0xc7; sbi 0x0f
    check(I8085, "b7 3ec7 de0f", &[("A", 0xb8), ("CY_flag", 0)]);
    // stc; mvi a,0; sbi 0xff -> wraps and borrows
    check(I8085, "37 3e00 deff", &[("A", 0), ("CY_flag", 1)]);
}

#[test]
fn i8085_stc_and_rotates_keep_the_auxiliary_carry() {
    // mvi a,0x0f; inr a (sets AC); stc / rlc / rrc / ral / rar
    for last in ["37", "07", "0f", "17", "1f"] {
        check(I8085, &format!("3e0f 3c {last}"), &[("AC_flag", 1)]);
    }
}

#[test]
fn i8085_computes_parity() {
    // mvi b,0; mvi a,1; adi 2; jpo skip; mvi b,0x55; skip:
    check(I8085, "0600 3e01 c602 e20b00 0655", &[("B", 0x55)]);
}

#[test]
fn i8085_psw_carries_the_flags() {
    // lxi sp,0xf000; mvi a,0; stc; push psw; pop b
    // (bit 1, the 8085's undocumented V flag, is whatever F held: 0 here)
    check(I8085, "3100f0 3e00 37 f5 c1", &[("BC", 0x0001)]);
    // lxi b,0x12d5; push b; pop psw
    check(
        I8085,
        "3100f0 01d512 c5 f1",
        &[
            ("A", 0x12),
            ("S_flag", 1),
            ("Z_flag", 1),
            ("AC_flag", 1),
            ("P_flag", 1),
            ("CY_flag", 1),
        ],
    );
}

#[test]
fn i8085_daa_runs() {
    // mvi a,0x9b; daa
    check(
        I8085,
        "3e9b 27",
        &[("A", 1), ("CY_flag", 1), ("AC_flag", 1)],
    );
}

#[test]
fn rabbit_pop_af_push_af_keeps_the_byte() {
    // ld sp,0xf000; ld bc,0x12ff; push bc; pop af; push af; pop hl
    for language in [
        "Rabbit2000:LE:16:default",
        "Rabbit3000:LE:16:default",
        "Rabbit4000:LE:16:default",
        "Rabbit6000:LE:16:default",
    ] {
        check(language, "3100f0 01ff12 c5 f1 f5 e1", &[("HL", 0x12ff)]);
    }
}

const Z380: &str = "Z380:LE:32:default";

#[test]
fn z380_index_instructions_are_not_branches() {
    // ld ix,0x1234; ld bc,1; add ix,bc; add ix,ix; ld (0xb000),ix
    check(
        Z380,
        "dd213412 010100 dd09 dd29 dd2200b0 2a00b0",
        &[("HL", 0x246a)],
    );
    // ld iy,(0xb000) after storing 0x246a there; ld sp,iy
    check(Z380, "216a24 2200b0 fd2a00b0 fdf9", &[("SP", 0x246a)]);
    // ld ix,0xb000; ld (ix+1),0x7f; inc (ix+1); dec (ix+1); inc (ix+1); ld a,(ix+1)
    check(
        Z380,
        "dd2100b0 dd36017f dd3401 dd3501 dd3401 dd7e01",
        &[("A", 0x80)],
    );
}

#[test]
fn z380_carry_survives_an_operand_that_wraps() {
    // ld sp,0xf000; scf; ld a,0; adc a,0xff; push af; pop hl
    check(Z380, "3100f0 37 3e00 ceff f5 e1", &[("HL", 0x0051)]);
    // scf; ld a,0; sbc a,0xff
    check(Z380, "3100f0 37 3e00 deff f5 e1", &[("HL", 0x0053)]);
    // or a; ld hl,0x0fff; ld bc,1; scf; adc hl,bc
    check(
        Z380,
        "21ff0f 010100 37 ed4a",
        &[("HL", 0x1001), ("H_flag", 1), ("C_flag", 0)],
    );
    // scf; ld hl,0; ld bc,0xffff; sbc hl,bc
    check(
        Z380,
        "37 210000 01ffff ed42",
        &[("HL", 0), ("C_flag", 1), ("Z_flag", 1)],
    );
}

#[test]
fn z380_rlc_clears_h_and_daa_runs() {
    // ld a,0xf; inc a (sets H); ld b,0x80; rlc b
    check(Z380, "3e0f 3c 0680 cb00", &[("B", 1), ("H_flag", 0)]);
    check(
        Z380,
        "b7 3e9a 27",
        &[("A", 0), ("C_flag", 1), ("H_flag", 1)],
    );
}

const EZ80: &str = "eZ80:LE:24:Z80";

#[test]
fn ez80_word_carry_ops_take_h_from_bit_11() {
    // or a; ld hl,0x000f; ld bc,1; adc hl,bc
    check(EZ80, "b7 210f00 010100 ed4a", &[("HLs", 0x10), ("F", 0)]);
    // or a; ld hl,0x0fff; ld bc,1; adc hl,bc
    check(
        EZ80,
        "b7 21ff0f 010100 ed4a",
        &[("HLs", 0x1000), ("F", 0x10)],
    );
    // or a; ld hl,0x1000; ld bc,1; sbc hl,bc
    check(
        EZ80,
        "b7 210010 010100 ed42",
        &[("HLs", 0x0fff), ("F", 0x12)],
    );
}

#[test]
fn ez80_daa_runs() {
    check(EZ80, "b7 3e9a 27", &[("A", 0), ("F", 0x55)]);
}

#[test]
fn sm83_banked_loads_and_stores_run() {
    const SM83: &str = "SM83:LE:16:default";
    // ld a,0x42; ld (0xd000),a; ld a,0; ld a,(0xd000)
    check(SM83, "3e42 ea00d0 3e00 fa00d0", &[("A", 0x42)]);
    // VRAM too
    check(SM83, "3e42 ea0080 3e00 fa0080", &[("A", 0x42)]);
    // ld (0x2000),a selects a ROM bank; a 32 KiB image has only one to select.
    check(SM83, "3e42 ea0020", &[("A", 0x42)]);
}
